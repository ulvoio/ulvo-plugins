package main

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// listenSpec is one handed-over socket as HAProxy must be told about it.
type listenSpec struct {
	Addr netip.AddrPort
	TLS  bool
	Edge bool // the third socket (round 14a): plain HTTP from a provider's tunnel
}

// layout says where every file of the generated configuration lives. Dir is
// the private memory-backed directory (sockets, certificates); Root holds
// haproxy.cfg, the maps and crt.list: it is Dir/cfg for the files in force and
// Dir/stage for the copy `haproxy -c` checks before anything is replaced.
type layout struct{ Dir, Root string }

func (l layout) cfg() string             { return l.Root + "/haproxy.cfg" }
func (l layout) lua() string             { return l.Root + "/ulvo.lua" }
func (l layout) err400() string          { return l.Root + "/400.http" }
func (l layout) crtList() string         { return l.Root + "/crt.list" }
func (l layout) mapPath(n string) string { return l.Root + "/m/" + n + ".map" }
func (l layout) pem(id string) string    { return l.Dir + "/crt/" + pemName(id) }

// pemName is the file name of a certificate ID ("sha256:<hex>"). It has no colon:
// HAProxy reads a colon in a path of `del ssl crt-list` as "path:line" and
// refuses the command (found on HAProxy 3.4.8), which cost a reload.
func pemName(id string) string { return strings.ReplaceAll(id, ":", "_") + ".pem" }

func (l layout) placeholder() string { return l.Dir + "/ph.pem" }
func (l layout) sock() string        { return l.Dir + "/rt.sock" }
func (l layout) logSock() string     { return l.Dir + "/log.sock" }

// The map files are of two kinds.
//
// perIDMaps hold what a route has, keyed by its ID: the limits, the mode of the
// security headers, the daemon key, and (round 15f) rw, ans, hdr and addr, the
// rule records of rules.go.
//
// routingMaps say which ID a request is: hosts, the two route maps (longest
// prefix), the two exact maps (host plus the cleaned path without its trailing
// slash, looked up first and only for a host that has an exact route) and the
// ACME paths.
//
// Round 15f-1, M4: a change of the table never opens a path. Each map is
// replaced as one version, but the maps one after the other, so a request can
// meet a mixture of the old and the new table. The order of the commits is
// (pushMaps in push.go):
//
//  1. the per-id maps as the UNION of the old and the new table (the new line
//     where both have the key), then the routing maps as the union, adds first
//     (routingAdd): from here every route of the new table exists with its
//     rules, and every route of the old table is still served as it was;
//  2. the routing maps in their final form (routingDrop: the prefix maps before
//     the exact maps, the hosts last, so that an old line never shows a shorter
//     route that neither table would have chosen);
//  3. the per-id maps in their final form: the records of a route that left go
//     only now, after nothing routes to it.
//
// The route of a request is then always one the old or the new table has for
// it, with its rules: a path that is refused by the old and the new table is
// never served. (The old order wrote the per-id maps first and the routing maps
// last, so a route that left lost its address rule while its line was still
// there, and a route whose kind changed had no rule for a moment.)
var (
	// Round 15f-2: authk and auth (the records, by auth id) come BEFORE ra (the
	// route's auth id) in the union step, so a password is in force at the
	// commit that a route names it (the order of a route that loses one is the
	// reverse of a harmless 503: the record goes first, then the line that names it).
	perIDMaps = []string{"plainok", "body", "timeout", "sec", "daemon", "rw", "ans", "hdr", "addr", "authk", "auth", "ra", "rate", "busy", "rq", "ck", "glen", "wake"}
	// Round 14a: the edge listener's route maps (routeedge, exactedge) and the
	// map of "PEER|HOST" (edge). A host becomes servable on the edge when its
	// line in edge is added, which is the LAST add; it stops being servable with
	// the FIRST drop. A change of a host's peer is such a pair of lines.
	//
	// Round 14c: `sources` (the origin lock's prefixes, 13.15) is added FIRST, so
	// a host's lock flag never meets a list that is not there yet, and dropped
	// last. A host with the flag and no list answers 403 to everybody.
	routingAdd  = []string{"sources", "exact80", "exact443", "exactedge", "route80", "route443", "routeedge", "acme", "guard", "hosts", "edge"}
	routingDrop = []string{"edge", "route80", "route443", "routeedge", "exact80", "exact443", "exactedge", "acme", "guard", "hosts", "sources"}
	mapNames    = slices.Concat(perIDMaps, routingAdd)
)

// files is everything the configuration is made of, by path below Root.
type files struct {
	Head     string            // everything before the route backends: a change of it needs a reload
	Backends string            // one backend per route
	Maps     map[string]string // map name to file content
	CrtList  string
}

func (f files) cfg() string { return f.Head + f.Backends }

const ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"

// logFormat is one JSON object with the keys of nginx's log_format. The
// PREFIX comes first (round 15d, S9), so a datagram cut by a long URL still
// counts: id, s, d, i, o, f, z, b; then t, m, h, p, c, r. The termination state
// f comes before b (the last key of the prefix: a cut line counts only when b
// is whole), because the 499 rule of the shared parser needs it for a line cut
// after the prefix. Strings go through
// the json converter; the duration %Ta (first byte of the request to the last
// of the response) is written as milliseconds with an exponent, which is the
// seconds as a JSON number ("1234.0e-3"). i and o are %U and %B (bytes with
// headers). b is the server's address "ip:port", "-:-" when no server was
// chosen (the parser maps it to "no backend"). z stands in the prefix, before
// b: HAProxy cuts a log line at 4096 bytes, and the early line is told by z
// (startFilter), so a long path must not cut it off. A request no route took
// has no id: HAProxy writes "-" for a variable that is not set.
// n is the reason a rule of the table answered: bad_request, address or rule
// (empty when none did; the shared parser reads it).
//
// Round 15e adds u, ua and rf after r (the prefix and the old keys keep their
// places). u is %Tr, the backend's time to the response headers in
// milliseconds (-1 when there was none, "-1.0e-3": the adapter reads a
// negative as absent), written like d. ua and rf are the User-Agent and the
// Referer, the ONLY headers in any log format (S9: no Authorization, Cookie
// or X-Forwarded-For). They and the path are not variables but capture slots
// (capSlotUA, capSlotReferer, capSlotPath: header captures first, then the
// `http-request capture path` rule, so the slot numbers are the order in the
// file): a capture cuts to its `len` itself, so the cut is in the proxy, and a
// capture is allocated only when something is captured. They go through
// json(utf8s): the plain json converter FAILS on invalid UTF-8 (and on a
// character above U+FFFF), which a cut in the middle of a character causes;
// utf8s drops what it cannot decode. An absent header, and the path of a
// request refused before the capture rule, print "-" (checked for variables on
// 3.4.8; for captures to be checked): the adapter reads a lone "-" as absent.
//
// Worst case of one line (S24, a test computes it): the json converter writes
// a byte as up to six (a control byte as \u00XX), "/" as two. method 32,
// host 253, path 512, user agent 256, referer 128 are cut or refused by the
// proxy (see frontend): 1,181 bytes, at most 7,086 escaped; the rest of the
// line (prefix with a 64-byte id, a server "[ipv6]:port", client, request id,
// numbers, keys and punctuation) is 400. Together 7,486 (TestWorstCaseLineFits):
// inside `log ... len 8192` (sdk.LogLineBytes) with 706 bytes to spare. The referer is
// cut at 128, not 256: the adapter reduces it to scheme://host and cuts that
// at 128, and the first 128 bytes of the header give the same result.
const logFormat = `{"id":"%[var(txn.id),json]","s":%ST,"d":%Ta.0e-3,"i":%U,"o":%B,"f":"%ts","z":"%[var(txn.z),json]","b":"%si:%sp","n":"%[var(txn.n),json]",` +
	`"t":%Ts.%ms,"m":"%[var(txn.method),json]","h":"%[var(txn.host),json]","p":"%[capture.req.hdr(2),json(utf8s)]",` +
	`"c":"%[var(txn.client),json]","r":"%[var(txn.rid),json]",` +
	`"u":%Tr.0e-3,"ua":"%[capture.req.hdr(0),json(utf8s)]","rf":"%[capture.req.hdr(1),json(utf8s)]"}`

// The capture slots the log format reads, and the bounds of the logged text
// (the SDK's: the contract of PROTOCOL.md 13.10). The referer is cut here at
// maxLoggedReferer, see logFormat.
const (
	capSlotUA      = 0
	capSlotReferer = 1
	capSlotPath    = 2

	maxLoggedMethod  = 32
	maxLoggedReferer = 128
)

// text builds the files for a model. It is a pure function of its inputs;
// every value in it was checked by parse.
func (m *model) text(l layout, ls []listenSpec, withPlaceholder bool) files {
	var f files
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	lim := m.Limits
	// expose-experimental-directives: `normalize-uri` (the cleaned path, F1) is
	// still called experimental in 3.4. lua-load: the one fixed script
	// (lua.go); tune.lua.maxmem bounds it (luaMaxMemMiB, measured at the caps).
	w("global\n    nbthread 1\n    maxconn 8192\n    hard-stop-after 1h\n    stats socket %s mode 600 level admin\n", l.sock())
	// tune.stick-counters 4 (H7): sc0 and sc1 the password lock (/64 and /48), sc2
	// the rate, sc3 the requests in flight. No set-dumpable: a core dump (which
	// would hold keys and hashes) stays off; a test holds it.
	w("    tune.stick-counters 4\n")
	// httpclient.retries 0 (round 11a): the wake call (wake.go) is never repeated
	// by HAProxy (the default of 3 turns a 3 s timeout into 12 s, trial T1).
	w("    expose-experimental-directives\n    tune.lua.maxmem %d\n    tune.lua.bool-sample-conversion normal\n    httpclient.retries 0\n    lua-load %s\n", luaMaxMemMiB, l.lua())
	w("    tune.bufsize %d\n    tune.maxrewrite 1024\n    tune.http.maxhdr 100\n    tune.ssl.cachesize 4000\n", lim.HeaderBytes+bufsizeExtra)
	w("    tune.h2.fe.max-concurrent-streams %d\n", lim.HTTP2MaxStreams)
	w("    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n    ssl-default-bind-ciphers %s\n\n", ciphers)
	// Two full defaults sections: one with rules cannot be inherited by another.
	// No `log` in global or in a defaults section (a log-profile there crashed 3.4.8).
	common := func() {
		w("    mode http\n    timeout http-request %ds\n    timeout http-keep-alive %ds\n    timeout client %ds\n    timeout client-fin 30s\n",
			lim.HeaderTimeoutSeconds, lim.IdleTimeoutSeconds, lim.BodyIdleTimeoutSeconds)
		w("    timeout connect %ds\n    timeout server %ds\n    timeout server-fin 30s\n    timeout tunnel %ds\n    timeout queue 10s\n",
			lim.DialTimeoutSeconds, lim.BodyIdleTimeoutSeconds, tunnelPlainSeconds)
		for _, e := range []struct {
			code int
			text string
		}{{400, "bad request"}, {408, "request timeout"}, {500, "internal error"}, {502, "bad gateway"}, {503, "service unavailable"}, {504, "gateway timeout"}} {
			w("    http-error status %d content-type text/plain string \"%s\\n\"\n", e.code, e.text)
		}
		// The 400 that HAProxy's own parser makes (a raw "#", two different Host
		// lines, a bad method) is the plugin's text too (round 15f-2 fix, sec S7b):
		// `http-error` does not reach it on 3.4.8 (tried), `errorfile` does.
		w("    errorfile 400 %s\n", l.err400())
	}
	w("defaults fdef\n    option http-restrict-req-hdr-names delete\n")
	common()
	w("\ndefaults routes\n")
	common()
	// abortonclose: a client that leaves gives its max_requests slot back at once
	// (round 15f-2), also while the application is still working on the request.
	w("    option abortonclose\n    balance roundrobin\n    retries %d\n    option redispatch 1\n    retry-on conn-failure\n    http-reuse safe\n", lim.DialAttempts-1)
	// the conditional form: an unconditional var() here crashed runtime-added backends
	w("    http-request set-timeout server var(txn.to) if { var(txn.to) -m found }\n")
	// An upgraded connection (the tunnel) is idle for at most 300 s (the defaults
	// above), and for 3600 s only on a route with max_requests of 1 to 100 and on
	// a route of the daemon with no timeout: the same rule as the nginx plugin's
	// timeTier. A frontend cannot set this timeout (it has no backend capability),
	// the backend does, from the variables the frontend set.
	long := fmt.Sprintf("    http-request set-timeout tunnel %ds if ", tunnelLongSeconds)
	w("%s{ var(txn.qbm) -m int ge 1 } { var(txn.qbm) -m int le %d }\n", long, pathrule.MaxLongInFlight)
	w("%s{ var(txn.dk) -m found } { var(txn.to) -m int ge %d }\n\n", long, tunnelLongSeconds*1000)
	stickTables(&b)
	for _, s := range ls {
		if s.TLS || s.Edge {
			continue
		}
		m.frontend(&b, l, "http", fmt.Sprintf("bind fd@3 # %s", s.Addr), false, false)
	}
	for _, s := range ls {
		if !s.TLS {
			continue
		}
		m.frontend(&b, l, "https", fmt.Sprintf("bind fd@4 ssl crt-list %s strict-sni alpn h2,http/1.1 # %s", l.crtList(), s.Addr), true, false)
	}
	for _, s := range ls {
		if !s.Edge {
			continue
		}
		// plain HTTP, no accept-proxy: the peer is the socket's own (rule S5)
		bind := fmt.Sprintf("bind fd@5 # %s", s.Addr)
		if m.EdgeHeader == "" {
			edgeMinimal(&b, bind)
		} else {
			m.frontend(&b, l, "https", bind, true, true)
		}
	}
	w("backend daemon from routes\n    server daemon %s\n\n", m.Daemon)
	f.Head = b.String()
	b.Reset()
	ids := make([]string, 0, len(m.Routes))
	for id := range m.Routes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		w("backend r_%s from routes\n", id)
		for _, s := range m.Routes[id].Backends {
			w("    server %s %s%s\n", s.Name, s.Addr, weightArg(s.Weight))
		}
		w("\n")
	}
	f.Backends = b.String()
	f.Maps = m.maps()
	f.CrtList = m.crtList(l, withPlaceholder)
	return f
}

// weightArg is the server line's weight: none for 1, HAProxy's default.
func weightArg(w int) string {
	if w <= 1 {
		return ""
	}
	return fmt.Sprintf(" weight %d", w)
}

// frontend writes one public frontend. The rules are in the order of the
// design: the ulvo- refusal is the first of both frontends.
//
// edge (round 14a, edge.go) is the third listener: it is a TLS host's request
// (scheme https, no 308, HSTS) on plain HTTP, with the three rules of edge.go
// switched on at the places marked below. Everything else is shared.
func (m *model) frontend(b *strings.Builder, l layout, scheme, bind string, tls, edge bool) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	r := func(rule string) { w("    %s\n", rule) }
	name := "fe_" + scheme
	if edge {
		name = "fe_edge"
	}
	// len 8192: HAProxy documents 80 to 65535 for a log's length (checked on
	// 3.4.8 only when the real proxy runs). The header captures come before
	// every http-request rule: they are the slots 0 and 1 of the log format.
	w("frontend %s from fdef\n    %s\n    log %s len %d format raw local0\n    log-steps close\n    log-format '%s'\n", name, bind, l.logSock(), sdk.LogLineBytes, logFormat)
	w("    capture request header User-Agent len %d\n    capture request header Referer len %d\n", sdk.MaxUserAgentBytes, maxLoggedReferer)
	// A server was chosen and the connection to it was refused or failed (after
	// the retries): HAProxy answers 503, nginx 502 (bad gateway), and so does
	// this: http-after-response rules also run on answers HAProxy makes itself
	// (configuration manual 4.2, "http-after-response"). The termination state
	// is "SC" for this and for "no server available" (503, which stays); only
	// the first has a server (srv_id, the sample "txn.sess_term_state" is
	// documented for exactly these rules). The body stays the 503 text.
	w("    http-after-response set-status 502 reason \"Bad Gateway\" if { status 503 } { txn.sess_term_state -m str SC } { srv_id -m found }\n")
	ret := func(status int, text, cond string) string {
		return fmt.Sprintf(`http-request return status %d content-type text/plain string "%s\n" %s`, status, text, cond)
	}
	// Round 15f-1, M2: no tunnel opens before the rules have run. A CONNECT that
	// the application answers with 2xx makes HAProxy a blind pipe to it (nothing
	// of the rules below applies inside, a forged Ulvo-Client included), so
	// CONNECT is refused first of all, on every host, over HTTP/1 and HTTP/2.
	// The other tunnel is the upgrade (below): only a WebSocket one is let on.
	r(ret(405, "method not allowed", `if { method CONNECT }`))
	// S4: first of all.
	r(ret(400, "bad request", `if { req.hdr_names(:) -m reg -i "(^|:)ulvo-" }`))
	r(ret(400, "bad request", `if { req.hdr_cnt(host) gt 1 }`))
	// Two Authorization lines are no credential (nginx answers 400 as well): 400
	// before the password step, so the request is never counted for the lock.
	r(ret(400, "bad request", `if { req.fhdr_cnt(authorization) gt 1 }`))
	// One Upgrade line whose whole value is "websocket". The fetches that split
	// a header at its commas (req.hdr) would let "websocket, h2c" and a second
	// line through, so the whole-line forms are used: req.fhdr, req.fhdr_cnt.
	r(ret(400, "bad request", `if { req.fhdr_cnt(upgrade) gt 1 }`))
	r(ret(400, "bad request", `if { req.fhdr_cnt(upgrade) eq 1 } !{ req.fhdr(upgrade) -m str -i websocket }`))
	// HAProxy drops an "Upgrade: h2c" itself; the header that goes with it is the trace
	r(ret(400, "bad request", `if { req.hdr_cnt(http2-settings) gt 0 }`))
	// A Host over 253 bytes is no host (a DNS name has at most 253): it is not
	// set, so it is not logged, and the request gets 404 (421 on TLS). The log
	// line has a bound that way, with no cut name that could match a route.
	// The key of a Host is the pathrule.HostKey: lower case, the port and ONE
	// trailing dot removed; a port that is no number up to 65535 makes no host.
	hostRules := func() {
		r(`acl h_ok req.hdr(host) -m reg "` + hostHeaderPattern + `"`)
		r(fmt.Sprintf(`http-request set-var(txn.host) req.hdr(host),field(1,:),lower,regsub("[.]\$",) if h_ok { req.hdr(host),field(1,:),length le %d }`, sdk.MaxHostBytes))
	}
	if edge {
		// Rule 1 of the edge: the peer and the host before anything else is read.
		hostRules()
		edgeHostLookup(r, ret, l)
	}
	r(`http-request set-var(txn.client) src,regsub(^::ffff:,)`)
	// A method over 32 bytes is no method: not logged (the core refuses it too).
	// (through a variable: an ACL on the `method` fetch itself with an integer
	// converter warns "original matching method was overwritten" on 3.4.8)
	r(`http-request set-var(txn.mraw) method`)
	r(fmt.Sprintf(`http-request set-var(txn.method) var(txn.mraw),upper if { var(txn.mraw),length le %d }`, maxLoggedMethod))
	// `path` is without the query. The capture cuts it at 512 bytes (slot 2).
	r(fmt.Sprintf(`http-request capture path len %d`, sdk.MaxPathBytes))
	r(`http-request set-var(txn.rid) uuid`)
	// On the edge the names go after the visitor header is read (rule 3).
	strip := func() {
		for _, n := range m.Strip {
			r("http-request del-header " + n)
		}
	}
	if !edge {
		// The names of strip_headers go first on the public frontends, the visitor
		// header among them: the origin lock (lock.go) reads it from these two.
		if m.EdgeHeader != "" {
			r(fmt.Sprintf(`http-request set-var(txn.vhc) req.fhdr_cnt(%s)`, m.EdgeHeader))
			r(fmt.Sprintf(`http-request set-var(txn.vh) req.fhdr(%s)`, m.EdgeHeader))
		}
		strip()
	}
	r(`http-request del-header _ -m sub`)
	cleanPathRules(r, ret, m.Limits.HeaderBytes+bufsizeExtra)
	if !edge {
		hostRules()
	}
	if tls && !edge {
		r(`http-request set-var(txn.sni) ssl_fc_sni,lower,regsub("[.]\$",)`)
		r(ret(421, "misdirected request", `unless { var(txn.sni),strcmp(txn.host) eq 0 }`))
	}
	// The host key: the exact name, else "*." and the rest; only names of the
	// plain host alphabet are looked up.
	hm := l.mapPath("hosts")
	r(`acl host_ok var(txn.host) -m reg "^[a-z0-9.-]+\$"`)
	r(fmt.Sprintf(`http-request set-var(txn.hk) var(txn.host) if host_ok { var(txn.host),map(%s) -m found }`, hm))
	r(fmt.Sprintf(`http-request set-var(txn.hk) var(txn.host),regsub(^[^.]+,*) if host_ok !{ var(txn.hk) -m found } { var(txn.host),regsub(^[^.]+,*),map(%s) -m found }`, hm))
	r(fmt.Sprintf(`http-request set-var(txn.hf) var(txn.hk),map(%s)`, hm))
	if !tls || edge {
		r(`http-request set-var-fmt(txn.ak) "%[path]/"`)
		r(fmt.Sprintf(`http-request set-var(txn.id) var(txn.ak),map_beg(%s) if { var(txn.hk) -m found }`, l.mapPath("acme")))
		r(`http-request set-var(txn.am) int(1) if { var(txn.id) -m found }`)
	}
	if edge {
		// an ACME path is a route without a host: not served here (rule 2)
		r(ret(421, "misdirected request", `if { var(txn.am) -m found }`))
	}
	rm, xm := "route80", "exact80"
	if tls {
		rm, xm = "route443", "exact443"
	}
	if edge {
		rm, xm = "routeedge", "exactedge"
	}
	// The key of the lookup is the cleaned path without one trailing slash (the
	// root is empty). An exact route wins, looked up only for a host that has
	// one (flag e); else the longest prefix route on a segment border
	// ("/" after the key, map_beg picks the longest).
	r(`http-request set-var(txn.kk) var(txn.ck),regsub("/\$",)`)
	r(`http-request set-var-fmt(txn.xk) "%[var(txn.hk)]%[var(txn.kk)]" if { var(txn.hf) -m sub e }`)
	r(fmt.Sprintf(`http-request set-var(txn.id) var(txn.xk),map_str(%s) if !{ var(txn.id) -m found } { var(txn.hf) -m sub e }`, l.mapPath(xm)))
	r(`http-request set-var-fmt(txn.rk) "%[var(txn.hk)]%[var(txn.kk)]/"`)
	r(fmt.Sprintf(`http-request set-var(txn.id) var(txn.rk),map_beg(%s) if !{ var(txn.id) -m found } { var(txn.hk) -m found }`, l.mapPath(rm)))
	if edge {
		// Rules 2 and 3: a route that has no backend to serve is 421; then the
		// visitor header, the names of strip_headers, and the client.
		edgeRouteRules(r, ret)
		visitorRules(r, ret, m.EdgeHeader)
		consoleRules(r, ret, l)
		strip()
		r(`http-request set-var(txn.client) src,regsub(^::ffff:,)`)
	} else if m.EdgeHeader != "" {
		// a table with an edge section (an edge peer or a marked host, 13.15)
		lockRules(r, ret, l)
	}
	// No set-log-level silent here (15d): a request no route took (unknown host,
	// the redirect) is logged with an empty id and counted as unrouted.
	if !tls {
		// The redirect is no route's request (protocol 0.3, order of a request): the
		// route is forgotten once it is known to be redirected.
		r(fmt.Sprintf(`http-request set-var(txn.rd) int(1) if { var(txn.hf) -m sub r } !{ var(txn.id),map(%s) -m found }`, l.mapPath("plainok")))
		// A password is never asked on port 80 of a host with TLS (round 15f-2 fix,
		// sec S2), whatever the host's redirect flag says: 308, like the flagged host.
		r(fmt.Sprintf(`http-request set-var(txn.rd) int(1) if { var(txn.hf) -m sub t } { var(txn.id),map_str(%s) -m found } !{ var(txn.id),map(%s) -m found }`, l.mapPath("ra"), l.mapPath("plainok")))
		r(`http-request unset-var(txn.id) if { var(txn.rd) -m found }`)
		r(`http-request redirect code 308 location "https://%[var(txn.host)]%[pathq]" if { var(txn.rd) -m found }`)
	}
	// F9, 5: the guarded host's 400, on the raw path, before any lookup answers.
	// (two ACLs, two matching methods: one var says whether either holds)
	r(`http-request set-var(txn.ab) int(1) if { var(txn.hf) -m sub g } !{ var(txn.am) -m found } p_amb`)
	r(`http-request set-var(txn.ab) int(1) if { var(txn.hf) -m sub g } !{ var(txn.am) -m found } p_bsl`)
	// Round 15f-2 fix, sec S7: more than 512 slashes in the raw path (the most a
	// route's path can hold) is a 400 on a guarded host, as nginx answers: nothing
	// legitimate asks for one. field(514,/) exists when there are 513 slashes.
	r(`http-request set-var(txn.ab) int(1) if { var(txn.hf) -m sub g } !{ var(txn.am) -m found } { path,field(514,/) -m found }`)
	frontendCase(r, l)
	r(`http-request set-var(txn.n) str(bad_request) if { var(txn.ab) -m found }`)
	// The guard's 400 keeps the id of the route the cleaned path chose (round
	// 15f-2 fix, sec S6): its access line says which route was probed.
	r(ret(400, "bad request", `if { var(txn.ab) -m found }`))
	r(ret(404, "unknown host", `unless { var(txn.id) -m found }`))
	r(fmt.Sprintf(`http-request set-var(txn.dk) var(txn.id),map(%s)`, l.mapPath("daemon")))
	// F8: the proxies' own internal paths are no one's route.
	r(`http-request set-var(txn.ri) int(1) if { var(txn.ck) -m reg "^/[.]ulvo-(act|tier)(/|\$)" } !{ var(txn.dk) -m found }`)
	r(`http-request unset-var(txn.id) if { var(txn.ri) -m found }`)
	r(ret(404, "not found", `if { var(txn.ri) -m found }`))
	// F9, 7: deny, then allow, on the peer of the socket (src,hex: 4 or 16
	// bytes); the check is Lua, entered only for a route with an address rule.
	r(fmt.Sprintf(`http-request set-var(txn.ac) var(txn.id),map_str(%s)`, l.mapPath("addr")))
	frontendClient(r, l)
	r(`http-request lua.ulvo_gate if { var(txn.ac) -m found }`)
	// Fail closed (round 15f-1, M3). HAProxy goes on with the next rule when a
	// Lua action fails (out of memory, an error, a timeout), which would be a
	// pass. The gate therefore sets txn.ok as the LAST thing it does when it lets
	// a request through (a refusal ends the transaction inside Lua), and this rule
	// answers 503 for any request of an address-ruled route that is not marked.
	r(ret(503, "service unavailable", `if { var(txn.ac) -m found } !{ var(txn.ok) -m found }`))
	// Round 15f-2, steps 8 and 9 (limits_conf.go): the password, then the rate.
	frontendPassword(r, l)
	frontendRate(r, l)
	r(fmt.Sprintf(`http-request set-var(txn.max) var(txn.id),map_str_int(%s,0)`, l.mapPath("body")))
	r(ret(413, "request too large", `if { var(txn.max) -m int gt 0 } { req.hdr_val(content-length),sub(txn.max) gt 0 }`))
	r(fmt.Sprintf(`http-request set-var(txn.to) var(txn.id),map_str_int(%s,60000)`, l.mapPath("timeout")))
	r(fmt.Sprintf(`http-request set-var(txn.sh) var(txn.id),map(%s)`, l.mapPath("sec")))
	// The rule's header changes (response side) and its own answer.
	r(fmt.Sprintf(`http-request set-var(txn.hd) var(txn.id),map_str(%s)`, l.mapPath("hdr")))
	r(`http-request set-var(txn.nd) var(txn.hd),field(1,;) if { var(txn.hd) -m found }`)
	r(fmt.Sprintf(`http-request set-var(txn.an) var(txn.id),map_str(%s)`, l.mapPath("ans")))
	r(`http-request lua.ulvo_answer if { var(txn.an) -m found }`)
	// ulvo_answer ends the transaction with its reply; reaching this rule means
	// it failed, and the request must not go on to the backend.
	r(ret(503, "service unavailable", `if { var(txn.an) -m found }`))
	// Round 15f-2, step 12: the requests in flight, then the request headers.
	frontendBusy(r, l)
	frontendRequestHeaders(r, l)
	// rewrite: the upstream path is the rewrite plus the rest of the cleaned
	// path behind the route's path (already in the encoded form of EncodePath);
	// the raw query stays. Without a rewrite the raw request goes on unchanged.
	r(fmt.Sprintf(`http-request set-var(txn.rr) var(txn.id),map_str(%s)`, l.mapPath("rw")))
	r(`http-request set-var(txn.pl) var(txn.rr),field(1,;),add(0) if { var(txn.rr) -m found }`)
	r(`http-request set-var-fmt(txn.up) "%[var(txn.rr),field(2,;),url_dec(0)]%[var(txn.ck),bytes(txn.pl)]" if { var(txn.rr) -m found }`)
	r(`http-request set-var(txn.up) str(/) if { var(txn.rr) -m found } { var(txn.up),length eq 0 }`)
	r(`http-request set-path "%[var(txn.up)]" if { var(txn.rr) -m found }`)
	// S4: only the daemon backend ever gets an Ulvo-* header.
	for _, h := range []string{"Ulvo-Route", "Ulvo-Client", "Ulvo-Scheme", "Ulvo-Request-Id"} {
		r("http-request del-header " + h + " unless { var(txn.dk) -m found }")
	}
	r(`http-request set-header Ulvo-Route %[var(txn.dk)] if { var(txn.dk) -m found }`)
	r(`http-request set-header Ulvo-Client %[var(txn.client)] if { var(txn.dk) -m found }`)
	r(fmt.Sprintf(`http-request set-header Ulvo-Scheme %s if { var(txn.dk) -m found }`, scheme))
	r(`http-request set-header Ulvo-Request-Id %[var(txn.rid)] if { var(txn.dk) -m found }`)
	consoleHeaders(r, edge)
	r(`http-request set-header X-Forwarded-For %[var(txn.client)]`)
	r(fmt.Sprintf(`http-request set-header X-Forwarded-Proto %s`, scheme))
	r(`http-request set-header X-Forwarded-Host %[var(txn.host)]`)
	r(`http-request set-header X-Request-Id %[var(txn.rid)]`)
	// A routed request writes one early line (status -1) so the adapter knows
	// something is in flight; it is not a request line (startFilter drops it).
	// txn.z is set right after it: the early line has "z":"-" (HAProxy writes "-" for a variable that is not set yet; checked on 3.4.8) and every later line
	// (also a close line with status -1, an aborted request) has "z":"1".
	r(`http-request do-log`)
	r(`http-request set-var(txn.z) int(1)`)
	// Round 11a: a route that sleeps holds the request here, after every rule and
	// the busy check (a visitor a rule refuses never wakes anything).
	wakeRules(r, l)
	r(`use_backend daemon if { var(txn.dk) -m found }`)
	r(`use_backend r_%[var(txn.id)]`)
	// Responses. Our headers fill in only what the application did not send.
	r(`http-response del-header Server`)
	r(`http-response del-header X-Powered-By`)
	// The rule's changes come after the application's answer and before the
	// defaults below, which fill only a name that is absent AND that the rule
	// did not name (txn.nd, ",name,name,"): a header the rule removed stays gone.
	r(`http-response lua.ulvo_headers if { var(txn.hd) -m found }`)
	// The same for the response: a rule that removes or sets a header (a cookie,
	// a policy) must not let the application's answer through unchanged when
	// the script failed half way; txn.hok is set by its last statement.
	r(`http-response return status 503 content-type text/plain string "service unavailable\n" if { var(txn.hd) -m found } !{ var(txn.hok) -m found }`)
	frontendResponse(r, l)
	nd := func(h string) string { return fmt.Sprintf(`!{ var(txn.nd) -m sub ",%s," }`, strings.ToLower(h)) }
	sec := func(h, val, modes string) {
		r(fmt.Sprintf(`http-response set-header %s "%s" if { var(txn.sh) -m str %s } !{ res.hdr(%s) -m found } %s`, h, val, modes, h, nd(h)))
	}
	sec("X-Content-Type-Options", "nosniff", "d s")
	sec("Referrer-Policy", "strict-origin-when-cross-origin", "d s")
	if tls {
		r(`http-response set-header Strict-Transport-Security "max-age=31536000" if { var(txn.sh) -m str d } { var(txn.hf) -m sub h } !{ res.hdr(strict-transport-security) -m found } ` + nd("Strict-Transport-Security"))
		r(`http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains" if { var(txn.sh) -m str s } { var(txn.hf) -m sub h } !{ res.hdr(strict-transport-security) -m found } ` + nd("Strict-Transport-Security"))
	}
	r(`http-response set-header X-Frame-Options "SAMEORIGIN" if { var(txn.sh) -m str d } !{ res.hdr(x-frame-options) -m found } ` + nd("X-Frame-Options"))
	r(`http-response set-header X-Frame-Options "DENY" if { var(txn.sh) -m str s } !{ res.hdr(x-frame-options) -m found } ` + nd("X-Frame-Options"))
	sec("Cross-Origin-Opener-Policy", "same-origin", "s")
	sec("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()", "s")
	w("\n")
}

// maps builds the map files. Keys never hold a blank (parse checked them).
func (m *model) maps() map[string]string {
	out := map[string]*strings.Builder{}
	for _, n := range mapNames {
		out[n] = &strings.Builder{}
	}
	line := func(n, k, v string) { fmt.Fprintf(out[n], "%s %s\n", k, v) }
	hosts := make([]string, 0, len(m.Hosts))
	for h := range m.Hosts {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		hr := m.Hosts[h]
		flags := "x"
		if hr.Redirect {
			flags += "r"
		}
		if hr.HSTS {
			flags += "h"
		}
		if hr.TLS {
			flags += "t"
		}
		if hr.Guarded {
			flags += "g"
		}
		if hr.HasExact {
			flags += "e"
		}
		if hr.CaseGuard {
			flags += "c"
		}
		if hr.StripBasic {
			flags += "b"
		}
		switch hr.Proxied {
		case sdk.ProxiedLock:
			flags += "l"
		case sdk.ProxiedOpen:
			flags += "o"
		}
		line("hosts", h, flags)
		if hr.EdgePeer != "" {
			line("edge", hr.EdgePeer+"|"+h, "1")
		}
	}
	for _, p := range m.Sources {
		line("sources", p.String(), "1")
	}
	// the auth records, sorted (the key and the realm; one line a user)
	for _, aid := range slices.Sorted(maps.Keys(m.Auth)) {
		a := m.Auth[aid]
		line("authk", aid, a.KeyB64+";"+pct(a.Realm))
		for _, u := range a.Users {
			line("auth", aid+":"+u.Name, u.Hash)
		}
	}
	ids := make([]string, 0, len(m.Routes))
	for id := range m.Routes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	guardLen := map[string]int{} // folded guard key to the path length (round 15f-3)
	for _, id := range ids {
		rt := m.Routes[id]
		key := strings.TrimSuffix(rt.Host+rt.Path, "/") + "/"
		if rt.Host != "" && m.Hosts[rt.Host].CaseGuard {
			line("glen", id, fmt.Sprint(pathLen(rt.Path)))
			if rt.Guards {
				gk := pathrule.Fold(strings.TrimSuffix(rt.Host+rt.Path, "/"))
				if rt.Rules.Exact {
					gk = guardExactMark + gk + guardEnd
				} else {
					gk += "/"
				}
				guardLen[gk] = pathLen(rt.Path)
			}
		}
		if rt.Host == "" {
			line("acme", strings.TrimSuffix(rt.Path, "/")+"/", id) // plain_only, enforced by parse
		} else if rt.Rules.Exact {
			xkey := strings.TrimSuffix(rt.Host+rt.Path, "/")
			line("exact80", xkey, id)
			if !rt.PlainOnly && m.Hosts[rt.Host].TLS {
				line("exact443", xkey, id)
			}
		} else {
			line("route80", key, id)
			if !rt.PlainOnly && m.Hosts[rt.Host].TLS {
				line("route443", key, id)
			}
		}
		// The edge's route maps hold every route of an edge host; a route with no
		// backend to serve (to_daemon, plain_only) has the value "!ID": it answers
		// 421 there, and the longest path still wins as on 443.
		if hr := m.Hosts[rt.Host]; rt.Host != "" && hr.EdgePeer != "" {
			val := id
			// Round 14d (feature console, 13.16): the daemon route of key
			// "server" of an exact edge host is the one daemon route served here.
			// (the host is exact: an edge host is never a wildcard, see table.go)
			if (rt.Daemon != "" && rt.Daemon != sdk.DaemonServer) || rt.PlainOnly {
				val = "!" + id
			}
			if rt.Rules.Exact {
				line("exactedge", strings.TrimSuffix(rt.Host+rt.Path, "/"), val)
			} else {
				line("routeedge", key, val)
			}
		}
		if rt.Rules.RW != "" {
			line("rw", id, rt.Rules.RW)
		}
		if rt.Rules.Ans != "" {
			line("ans", id, rt.Rules.Ans)
		}
		if rt.Rules.Hdr != "" {
			line("hdr", id, rt.Rules.Hdr)
		}
		if rt.Rules.Addr != "" {
			line("addr", id, rt.Rules.Addr)
		}
		if rt.Wake {
			line("wake", id, wakeRecord(rt.WakeSeconds, rt.WakeGroup)) // round 11a: held, not served (wake.go)
		}
		for _, rec := range []struct{ name, val string }{
			{"ra", rt.Rules.Auth}, {"rate", rt.Rules.Rate}, {"busy", rt.Rules.Busy}, {"rq", rt.Rules.RQ}, {"ck", rt.Rules.CK},
		} {
			if rec.val != "" {
				line(rec.name, id, rec.val)
			}
		}
		if rt.PlainOnly || rt.AllowPlain {
			line("plainok", id, "1")
		}
		line("body", id, fmt.Sprint(rt.MaxBody))
		line("timeout", id, fmt.Sprint(rt.TimeoutMS))
		line("sec", id, string(rt.Sec))
		if rt.Daemon != "" {
			line("daemon", id, rt.Daemon)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(guardLen)) {
		line("guard", k, fmt.Sprint(guardLen[k]))
	}
	res := make(map[string]string, len(out))
	for n, sb := range out {
		res[n] = sb.String()
	}
	return res
}

// crtList is the crt-list file: one line per certificate with the hosts it
// serves as SNI filters. With no certificate at all a placeholder line keeps
// `strict-sni` startable; its name matches no host.
func (m *model) crtList(l layout, withPlaceholder bool) string {
	var b strings.Builder
	ch := m.certHosts()
	for _, id := range m.certIDs() {
		fmt.Fprintf(&b, "%s %s\n", l.pem(id), strings.Join(ch[id], " "))
	}
	if b.Len() == 0 && withPlaceholder {
		fmt.Fprintf(&b, "%s placeholder.invalid\n", l.placeholder())
	}
	return b.String()
}
