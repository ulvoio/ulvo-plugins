package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

// listenSpec is one handed-over socket as HAProxy must be told about it.
type listenSpec struct {
	Addr netip.AddrPort
	TLS  bool
}

// layout says where every file of the generated configuration lives. Dir is
// the private memory-backed directory (sockets, certificates); Root holds
// haproxy.cfg, the maps and crt.list: it is Dir/cfg for the files in force and
// Dir/stage for the copy `haproxy -c` checks before anything is replaced.
type layout struct{ Dir, Root string }

func (l layout) cfg() string             { return l.Root + "/haproxy.cfg" }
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

// mapNames are the map files, in the order they are written and committed over
// the runtime socket: the routing maps last, so a new route never routes before
// its limits and headers exist. (For a removed route the order is not the best
// one: its limits go before its route; it then answers with defaults for a
// moment, which is harmless.)
var mapNames = []string{"plainok", "body", "timeout", "sec", "daemon", "acme", "hosts", "route80", "route443"}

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
const logFormat = `{"id":"%[var(txn.id),json]","s":%ST,"d":%Ta.0e-3,"i":%U,"o":%B,"f":"%ts","z":"%[var(txn.z),json]","b":"%si:%sp",` +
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
	w("global\n    nbthread 1\n    maxconn 8192\n    hard-stop-after 1h\n    stats socket %s mode 600 level admin\n", l.sock())
	w("    tune.bufsize %d\n    tune.maxrewrite 1024\n    tune.http.maxhdr 100\n    tune.ssl.cachesize 4000\n", lim.HeaderBytes+1024)
	w("    tune.h2.fe.max-concurrent-streams %d\n", lim.HTTP2MaxStreams)
	w("    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n    ssl-default-bind-ciphers %s\n\n", ciphers)
	// Two full defaults sections: one with rules cannot be inherited by another.
	// No `log` in global or in a defaults section (a log-profile there crashed 3.4.8).
	common := func() {
		w("    mode http\n    timeout http-request %ds\n    timeout http-keep-alive %ds\n    timeout client %ds\n    timeout client-fin 30s\n",
			lim.HeaderTimeoutSeconds, lim.IdleTimeoutSeconds, lim.BodyIdleTimeoutSeconds)
		w("    timeout connect %ds\n    timeout server %ds\n    timeout server-fin 30s\n    timeout tunnel 1h\n    timeout queue 10s\n",
			lim.DialTimeoutSeconds, lim.BodyIdleTimeoutSeconds)
		for _, e := range []struct {
			code int
			text string
		}{{400, "bad request"}, {408, "request timeout"}, {500, "internal error"}, {502, "bad gateway"}, {503, "service unavailable"}, {504, "gateway timeout"}} {
			w("    http-error status %d content-type text/plain string \"%s\\n\"\n", e.code, e.text)
		}
	}
	w("defaults fdef\n    option http-restrict-req-hdr-names delete\n")
	common()
	w("\ndefaults routes\n")
	common()
	w("    balance roundrobin\n    retries %d\n    option redispatch 1\n    retry-on conn-failure\n    http-reuse safe\n", lim.DialAttempts-1)
	// the conditional form: an unconditional var() here crashed runtime-added backends
	w("    http-request set-timeout server var(txn.to) if { var(txn.to) -m found }\n\n")
	for _, s := range ls {
		if s.TLS {
			continue
		}
		m.frontend(&b, l, "http", fmt.Sprintf("bind fd@3 # %s", s.Addr), false)
	}
	for _, s := range ls {
		if !s.TLS {
			continue
		}
		m.frontend(&b, l, "https", fmt.Sprintf("bind fd@4 ssl crt-list %s strict-sni alpn h2,http/1.1 # %s", l.crtList(), s.Addr), true)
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
			w("    server %s %s\n", s.Name, s.Addr)
		}
		w("\n")
	}
	f.Backends = b.String()
	f.Maps = m.maps()
	f.CrtList = m.crtList(l, withPlaceholder)
	return f
}

// frontend writes one public frontend. The rules are in the order of the
// design: the podos- refusal is the first of both frontends.
func (m *model) frontend(b *strings.Builder, l layout, scheme, bind string, tls bool) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	r := func(rule string) { w("    %s\n", rule) }
	name := "fe_" + scheme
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
	// S4: first of all.
	r(ret(400, "bad request", `if { req.hdr_names(:) -m reg -i "(^|:)podos-" }`))
	r(ret(400, "bad request", `if { req.hdr_cnt(host) gt 1 }`))
	r(ret(400, "bad request", `if { req.hdr_cnt(upgrade) gt 0 } !{ req.hdr(upgrade) -m str -i websocket }`))
	// HAProxy drops an "Upgrade: h2c" itself; the header that goes with it is the trace
	r(ret(400, "bad request", `if { req.hdr_cnt(http2-settings) gt 0 }`))
	r(`http-request set-var(txn.client) src,regsub(^::ffff:,)`)
	// A method over 32 bytes is no method: not logged (the core refuses it too).
	// The length goes through a variable: an ACL on the `method` fetch has its
	// own match method (meth), so a converter and an operator after it made
	// HAProxy warn "original matching method 'method' was overwritten" at every
	// load (checked on 3.4.8 with haproxy -c).
	r(`http-request set-var(txn.mlen) method,length`)
	r(fmt.Sprintf(`http-request set-var(txn.method) method,upper if { var(txn.mlen) -m int le %d }`, maxLoggedMethod))
	// `path` is without the query. The capture cuts it at 512 bytes (slot 2).
	r(fmt.Sprintf(`http-request capture path len %d`, sdk.MaxPathBytes))
	r(`http-request set-var(txn.rid) uuid`)
	for _, n := range m.Strip {
		r("http-request del-header " + n)
	}
	r(`http-request del-header _ -m sub`)
	// A Host over 253 bytes is no host (a DNS name has at most 253): it is not
	// set, so it is not logged, and the request gets 404 (421 on TLS). The log
	// line has a bound that way, with no cut name that could match a route.
	r(fmt.Sprintf(`http-request set-var(txn.host) req.hdr(host),field(1,:),lower if { req.hdr(host),field(1,:),length le %d }`, sdk.MaxHostBytes))
	if tls {
		r(`http-request set-var(txn.sni) ssl_fc_sni,lower`)
		r(ret(421, "misdirected request", `unless { var(txn.sni),strcmp(txn.host) eq 0 }`))
	}
	// The host key: the exact name, else "*." and the rest; only names of the
	// plain host alphabet are looked up.
	hm := l.mapPath("hosts")
	r(`acl host_ok var(txn.host) -m reg "^[a-z0-9.-]+\$"`)
	r(fmt.Sprintf(`http-request set-var(txn.hk) var(txn.host) if host_ok { var(txn.host),map(%s) -m found }`, hm))
	r(fmt.Sprintf(`http-request set-var(txn.hk) var(txn.host),regsub(^[^.]+,*) if host_ok !{ var(txn.hk) -m found } { var(txn.host),regsub(^[^.]+,*),map(%s) -m found }`, hm))
	r(fmt.Sprintf(`http-request set-var(txn.hf) var(txn.hk),map(%s)`, hm))
	if !tls {
		r(`http-request set-var-fmt(txn.ak) "%[path]/"`)
		r(fmt.Sprintf(`http-request set-var(txn.id) var(txn.ak),map_beg(%s) if { var(txn.hk) -m found }`, l.mapPath("acme")))
	}
	rm := "route80"
	if tls {
		rm = "route443"
	}
	r(`http-request set-var-fmt(txn.rk) "%[var(txn.hk)]%[path]/"`)
	r(fmt.Sprintf(`http-request set-var(txn.id) var(txn.rk),map_beg(%s) if !{ var(txn.id) -m found } { var(txn.hk) -m found }`, l.mapPath(rm)))
	// No set-log-level silent here (15d): a request no route took (unknown host,
	// the redirect) is logged with an empty id and counted as unrouted.
	if !tls {
		r(fmt.Sprintf(`http-request redirect code 308 location "https://%%[var(txn.host)]%%[pathq]" if { var(txn.hf) -m sub r } !{ var(txn.id),map(%s) -m found }`, l.mapPath("plainok")))
	}
	r(ret(404, "unknown host", `unless { var(txn.id) -m found }`))
	r(fmt.Sprintf(`http-request set-var(txn.max) var(txn.id),map_str_int(%s,0)`, l.mapPath("body")))
	r(ret(413, "request too large", `if { var(txn.max) -m int gt 0 } { req.hdr_val(content-length),sub(txn.max) gt 0 }`))
	r(fmt.Sprintf(`http-request set-var(txn.to) var(txn.id),map_str_int(%s,3600000)`, l.mapPath("timeout")))
	r(fmt.Sprintf(`http-request set-var(txn.sh) var(txn.id),map(%s)`, l.mapPath("sec")))
	r(fmt.Sprintf(`http-request set-var(txn.dk) var(txn.id),map(%s)`, l.mapPath("daemon")))
	// S4: only the daemon backend ever gets a Podos-* header.
	for _, h := range []string{"Podos-Route", "Podos-Client", "Podos-Scheme", "Podos-Request-Id"} {
		r("http-request del-header " + h + " unless { var(txn.dk) -m found }")
	}
	r(`http-request set-header Podos-Route %[var(txn.dk)] if { var(txn.dk) -m found }`)
	r(`http-request set-header Podos-Client %[var(txn.client)] if { var(txn.dk) -m found }`)
	r(fmt.Sprintf(`http-request set-header Podos-Scheme %s if { var(txn.dk) -m found }`, scheme))
	r(`http-request set-header Podos-Request-Id %[var(txn.rid)] if { var(txn.dk) -m found }`)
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
	r(`use_backend daemon if { var(txn.dk) -m found }`)
	r(`use_backend r_%[var(txn.id)]`)
	// Responses. Our headers fill in only what the application did not send.
	r(`http-response del-header Server`)
	r(`http-response del-header X-Powered-By`)
	sec := func(h, val, modes string) {
		r(fmt.Sprintf(`http-response set-header %s "%s" if { var(txn.sh) -m str %s } !{ res.hdr(%s) -m found }`, h, val, modes, h))
	}
	sec("X-Content-Type-Options", "nosniff", "d s")
	sec("Referrer-Policy", "strict-origin-when-cross-origin", "d s")
	if tls {
		r(`http-response set-header Strict-Transport-Security "max-age=31536000" if { var(txn.sh) -m str d } { var(txn.hf) -m sub h } !{ res.hdr(strict-transport-security) -m found }`)
		r(`http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains" if { var(txn.sh) -m str s } { var(txn.hf) -m sub h } !{ res.hdr(strict-transport-security) -m found }`)
	}
	r(`http-response set-header X-Frame-Options "SAMEORIGIN" if { var(txn.sh) -m str d } !{ res.hdr(x-frame-options) -m found }`)
	r(`http-response set-header X-Frame-Options "DENY" if { var(txn.sh) -m str s } !{ res.hdr(x-frame-options) -m found }`)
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
		line("hosts", h, flags)
	}
	ids := make([]string, 0, len(m.Routes))
	for id := range m.Routes {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		rt := m.Routes[id]
		key := strings.TrimSuffix(rt.Host+rt.Path, "/") + "/"
		if rt.Host == "" {
			line("acme", strings.TrimSuffix(rt.Path, "/")+"/", id) // plain_only, enforced by parse
		} else {
			line("route80", key, id)
			if !rt.PlainOnly && m.Hosts[rt.Host].TLS {
				line("route443", key, id)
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
