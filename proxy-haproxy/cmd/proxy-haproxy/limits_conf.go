package main

import (
	"fmt"
	"strings"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
)

// The frontend rules of round 15f-2, in the order of a request (design 3):
// the address check, the password (8), the rate (9), the body limit, the
// rule's own answer, then the requests in flight and the request headers (12),
// and on the way back the cookie flags and the cache rule.
//
// Variables of this file are all named q...: conf.go owns the others (ak, rk,
// ck and xk are taken there). Lua only classifies (lua2.go): the answers are
// plain rules here, and a Lua step that fails sets no pass variable, so a fixed
// rule after it closes (503 on the request side; no Set-Cookie and no-store on
// the response side).

// Stick tables (sizes of design 5, 6, 11). One entry costs 100 to 160 bytes and
// only when written. st_busy keeps an entry that a live stream holds even when
// it is full or expired (trial H6c). All of them store gpc0 (a rate and the
// lock count in it; show table can then filter an empty list to read the size).
func stickTables(b *strings.Builder) {
	for _, t := range []struct {
		name         string
		size, expire string
	}{
		{"st_authfail", "8192", "120s"}, {"st_authfail48", "8192", "120s"},
		{"st_rate_s", "8192", "2s"}, {"st_rate_m", "24576", "120s"},
		// An idle entry has no value (the count is the streams that hold it), so it
		// expires fast; 16,384 is 64 environments of 256 limited routes (the cap of
		// a route rule per environment), so ordinary churn cannot fill it (round
		// 15f-2 fix, qa S1). Entries are made on demand: a size costs nothing idle.
		{"st_busy", "16384", "10s"},
	} {
		fmt.Fprintf(b, "backend %s from fdef\n    stick-table type string len 64 size %s expire %s store gpc0\n\n", t.name, tableSize(t.name, t.size), t.expire)
	}
}

// tableNames are the names Status reports as full (the names without st_).
var tableNames = []string{"authfail", "authfail48", "rate_s", "rate_m", "busy"}

// frontendClient looks up the rule records that need the client's address and
// builds the client keys from `src,hex` (trial H6b: ipmask is wrong for ::1):
// IPv4 and a v4-mapped peer are 8 hex digits (the /32), an IPv6 peer is the
// first 16 (the /64), and its /48 is the first 12 (none for IPv4).
func frontendClient(r func(string), l layout) {
	r(fmt.Sprintf(`http-request set-var(txn.qau) var(txn.id),map_str(%s)`, l.mapPath("ra")))
	r(fmt.Sprintf(`http-request set-var(txn.qrt) var(txn.id),map_str(%s)`, l.mapPath("rate")))
	r(`http-request set-var(txn.pr) src,hex if { var(txn.ac) -m found }`)
	r(`http-request set-var(txn.pr) src,hex if !{ var(txn.pr) -m found } { var(txn.qau) -m found }`)
	r(`http-request set-var(txn.pr) src,hex if !{ var(txn.pr) -m found } { var(txn.qrt) -m found }`)
	r(`http-request set-var(txn.qpm) var(txn.pr),regsub(^00000000000000000000FFFF,) if { var(txn.qau) -m found } || { var(txn.qrt) -m found }`)
	r(`http-request set-var(txn.qk64) var(txn.qpm),bytes(0,16) if { var(txn.qpm) -m found }`)
	r(`http-request set-var(txn.qk48) var(txn.qpm),bytes(0,12) if { var(txn.qpm),length gt 8 }`)
}

// answer429 and answer401 are the fixed refusals: no route response headers, no
// cookie flags, no-store.
func answer429(cond string) string {
	return `http-request return status 429 content-type text/plain string "429 Too Many Requests" hdr Retry-After "%[var(txn.qra)]" hdr Cache-Control no-store ` + cond
}

func answer401(cond string) string {
	return `http-request return status 401 content-type text/plain string "401 Unauthorized" hdr WWW-Authenticate "Basic realm=\"%[var(txn.qrealm)]\", charset=\"UTF-8\"" hdr Cache-Control no-store ` + cond
}

// frontendPassword is step 8. A locked client is answered 429 before any hash
// is computed. The user for the lookup of the hash is cut from the header here
// (a hint only: Lua computes the HMAC over its own strict reading, and a hash
// equals only for that very "user:password"). A failure of the script, or a
// request that no step classified, is a 503. A right password removes the
// Authorization header; on every other route of a host with a password a Basic
// one is removed too (S2).
func frontendPassword(r func(string), l layout) {
	au := `{ var(txn.qau) -m found }`
	r(fmt.Sprintf(`http-request set-var(txn.qa) var(txn.qau),map_str(%s) if %s`, l.mapPath("authk"), au))
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + au + ` !{ var(txn.qa) -m found }`)
	r(`http-request set-var(txn.qrealm) var(txn.qa),field(2,;),url_dec(0) if ` + au)
	r(fmt.Sprintf(`http-request set-var-fmt(txn.ql1) "%%[var(txn.qau)]|%%[var(txn.qk64)]|%%[date,div(%d)]" if %s`, pathrule.AuthWindowSeconds, au))
	r(fmt.Sprintf(`http-request set-var-fmt(txn.ql2) "%%[var(txn.qau)]|%%[var(txn.qk48)]|%%[date,div(%d)]" if %s { var(txn.qk48) -m found }`, pathrule.AuthWindowSeconds, au))
	// The lock is READ without tracking (round 15f-2 fix, sec M1): a request that
	// is not a counted failure must not create an entry, or thousands of uncounted
	// visitors would push a locked client out of the full table. An entry is made
	// only for a counted failure, below.
	r(fmt.Sprintf(`http-request set-var(txn.qlk) int(1) if %s { var(txn.ql1),table_gpc0(st_authfail) ge %d }`, au, pathrule.AuthFailures))
	r(fmt.Sprintf(`http-request set-var(txn.qlk) int(1) if %s { var(txn.qk48) -m found } { var(txn.ql2),table_gpc0(st_authfail48) ge %d }`, au, pathrule.AuthFailures48))
	r(`http-request set-var(txn.n) str(password) if { var(txn.qlk) -m found }`)
	r(fmt.Sprintf(`http-request set-var(txn.qra) date,mod(%d),neg,add(%d) if { var(txn.qlk) -m found }`, pathrule.AuthWindowSeconds, pathrule.AuthWindowSeconds))
	r(answer429(`if { var(txn.qlk) -m found }`))
	r(`http-request set-var(txn.qcu) req.fhdr(authorization),regsub("^[[:blank:]]*[Bb][Aa][Ss][Ii][Cc][[:blank:]]+",),b64dec,field(1,:) if ` + au)
	r(`http-request set-var-fmt(txn.quk) "%[var(txn.qau)]:%[var(txn.qcu)]" if ` + au)
	r(fmt.Sprintf(`http-request set-var(txn.qah) var(txn.quk),map_str(%s) if %s`, l.mapPath("auth"), au))
	r(`http-request lua.podos_auth if ` + au)
	// a counted failure raises both locks; the 401 of a credential that was not
	// asked for is not counted
	bad := `{ var(txn.auth_bad) -m found }`
	r(`http-request track-sc0 var(txn.ql1) table st_authfail if ` + bad)
	r(`http-request track-sc1 var(txn.ql2) table st_authfail48 if ` + bad + ` { var(txn.qk48) -m found }`)
	// Fail closed: a counted failure whose entry cannot be made (every entry of
	// the table is held by a live stream) is answered 503 and never the 401 of a
	// guess that went uncounted. The zone is named in the next status.
	r(`http-request lua.podos_zone authfail if ` + bad + ` !{ sc_tracked(0) }`)
	r(`http-request lua.podos_zone authfail48 if ` + bad + ` { var(txn.qk48) -m found } !{ sc_tracked(1) }`)
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + bad + ` !{ sc_tracked(0) }`)
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + bad + ` { var(txn.qk48) -m found } !{ sc_tracked(1) }`)
	r(`http-request sc-inc-gpc0(0) if ` + bad)
	r(`http-request sc-inc-gpc0(1) if ` + bad + ` { var(txn.qk48) -m found }`)
	r(`http-request set-var(txn.n) str(password_wrong) if { var(txn.auth_bad) -m found }`)
	r(`http-request set-var(txn.n) str(password) if { var(txn.auth_none) -m found }`)
	r(answer401(`if { var(txn.auth_bad) -m found }`))
	r(answer401(`if { var(txn.auth_none) -m found }`))
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + au + ` !{ var(txn.auth_ok) -m found }`)
	r(`http-request del-header Authorization if ` + au)
	// A Basic credential anywhere in a comma-joined value ("Bearer t, Basic x")
	// takes the whole header off (sec L3): a value with two schemes is no single
	// credential, and one line is all there is (two lines are a 400 in conf.go).
	r(`http-request del-header Authorization if { var(txn.hf) -m sub b } { req.fhdr(authorization) -m reg -i "(^|,)[[:blank:]]*basic([[:blank:]]|,|\$)" }`)
}

// frontendRate is step 9: the count of the client in the window of the origin
// rule is raised by one, and over the limit is a 429 (the refused requests
// count too). A counter that cannot be tracked (every entry in use) is a 503
// (the contract's "fail closed"); a full table whose entries are idle evicts
// the oldest and tracks.
func frontendRate(r func(string), l layout) {
	rt := `{ var(txn.qrt) -m found }`
	over := `{ var(txn.qrc),sub(txn.qrn) gt 0 }`
	throwTestRules(r, "txn.qrt")
	r(`http-request set-var(txn.qrn) var(txn.qrt),field(2,;),add(0) if ` + rt)
	r(`http-request set-var(txn.qrp) var(txn.qrt),field(3,;),add(0) if ` + rt)
	r(`http-request set-var-fmt(txn.qrk) "%[var(txn.qrt),field(1,;)]|%[var(txn.qk64)]|%[date,div(txn.qrp)]" if ` + rt)
	r(`http-request track-sc2 var(txn.qrk) table st_rate_s if ` + rt + ` { var(txn.qrp) -m int 1 }`)
	r(`http-request track-sc2 var(txn.qrk) table st_rate_m if ` + rt + ` { var(txn.qrp) -m int 60 }`)
	// Fail closed (round 15f-2 fix, sec L1): a counter that cannot be tracked
	// answers 503, never a pass.
	r(`http-request lua.podos_zone rate if ` + rt + ` !{ sc_tracked(2) }`)
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + rt + ` !{ sc_tracked(2) }`)
	r(`http-request set-var(txn.qrc) sc_inc_gpc0(2) if ` + rt)
	r(`http-request set-var(txn.n) str(rate) if ` + rt + ` ` + over)
	r(`http-request set-var(txn.qra) date,mod(txn.qrp),neg,add(txn.qrp) if ` + rt + ` ` + over)
	r(answer429(`if ` + rt + ` ` + over))
}

// frontendBusy is the first half of step 12: the stream tracks the origin's
// entry of st_busy; sc_trackers counts the streams that hold it, this one
// included (H6a), and frees at the stream's end. A route whose counter is not
// tracked answers 503 busy as well: the closed answer.
func frontendBusy(r func(string), l layout) {
	bz := `{ var(txn.qbz) -m found }`
	busy := `http-request return status 503 content-type text/plain string "service busy" `
	r(fmt.Sprintf(`http-request set-var(txn.qbz) var(txn.id),map_str(%s)`, l.mapPath("busy")))
	r(`http-request set-var(txn.qbk) var(txn.qbz),field(1,;) if ` + bz)
	r(`http-request set-var(txn.qbm) var(txn.qbz),field(2,;),add(0) if ` + bz)
	throwTestRules(r, "txn.qbz")
	busyTestRules(r, busy)
	r(`http-request track-sc3 var(txn.qbk) table st_busy if ` + bz)
	r(`http-request lua.podos_zone busy if ` + bz + ` !{ sc_tracked(3) }`)
	r(`http-request set-var(txn.qbt) sc_trackers(3) if ` + bz)
	r(`http-request set-var(txn.n) str(busy) if ` + bz + ` !{ var(txn.qbt) -m found }`)
	r(`http-request set-var(txn.n) str(busy) if ` + bz + ` { var(txn.qbt),sub(txn.qbm) gt 0 }`)
	r(busy + `if ` + bz + ` !{ var(txn.qbt) -m found }`)
	r(busy + `if ` + bz + ` { var(txn.qbt),sub(txn.qbm) gt 0 }`)
}

// frontendRequestHeaders is the second half of step 12: Lua unpacks the record
// into txn.rqN (set) and txn.rdN (remove); the lines below are fixed per name of
// the closed list, so a rule supplies values only and nothing is configuration.
func frontendRequestHeaders(r func(string), l layout) {
	qr := `{ var(txn.qrq) -m found }`
	// A visitor's own value of a name that goes upstream only by a rule never does.
	for _, n := range pathrule.RequestHeaderNames {
		if n.Default == pathrule.DefaultRemove {
			r("http-request del-header " + n.Name)
		}
	}
	r(fmt.Sprintf(`http-request set-var(txn.qcr) var(txn.id),map_str(%s)`, l.mapPath("ck"))) // read by frontendResponse
	r(fmt.Sprintf(`http-request set-var(txn.qrq) var(txn.id),map_str(%s)`, l.mapPath("rq")))
	r(`http-request lua.podos_rq if ` + qr)
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" if ` + qr + ` !{ var(txn.rq_ok) -m found }`)
	for i, n := range pathrule.RequestHeaderNames {
		if n.Mode == pathrule.SetOrRemove {
			r(fmt.Sprintf(`http-request set-header %s "%%[var(txn.rq%d)]" if %s { var(txn.rq%d) -m found }`, n.Name, i, qr, i))
		}
		r(fmt.Sprintf(`http-request del-header %s if %s { var(txn.rd%d) -m found }`, n.Name, qr, i))
	}
}

// frontendResponse runs the cookie flags and the cache rule of a password route
// after the rule's response headers and before the default ones. When the
// script failed (no txn.ck_ok) every Set-Cookie of the answer goes and
// Cache-Control is no-store: the closed answer.
func frontendResponse(r func(string), l layout) {
	r(`http-response lua.podos_resp if { var(txn.qcr) -m found } || { var(txn.qau) -m found }`)
	for _, c := range []string{`{ var(txn.qcr) -m found }`, `{ var(txn.qau) -m found }`} {
		r(`http-response del-header Set-Cookie if ` + c + ` !{ var(txn.ck_ok) -m found }`)
		r(`http-response set-header Cache-Control no-store if ` + c + ` !{ var(txn.ck_ok) -m found }`)
	}
}
