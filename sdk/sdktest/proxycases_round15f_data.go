package sdktest

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The vector groups of the rules cases that testdata/rules15f.json does not
// hold yet, written in the same types (a request, a table, a want). They are
// the contribution of the sdk track to the file: the join moves them into it.

func tlsClient(c net.Conn, sni string, f *pfx) *tls.Conn {
	return tls.Client(c, &tls.Config{ServerName: sni, RootCAs: f.core.CAPool(), NextProtos: []string{"http/1.1"}})
}

// --- small builders ---

func rq(name, table, scheme, host, raw string, want pathrule.VectorWant) ruleVec {
	return ruleVec{VectorRequest: pathrule.VectorRequest{
		Name: name, Group: "", Table: table, Scheme: scheme, Host: host, Method: "GET", Raw: raw,
		Peer: "127.0.0.1", Headers: map[string]string{}, Want: want,
	}}
}

func (v ruleVec) peer(p string) ruleVec { v.Peer = p; return v }
func (v ruleVec) method(m string) ruleVec {
	v.Method = m
	return v
}
func (v ruleVec) hdr(kv ...string) ruleVec {
	h := map[string]string{}
	for k, x := range v.Headers {
		h[k] = x
	}
	for i := 0; i+1 < len(kv); i += 2 {
		h[kv[i]] = kv[i+1]
	}
	v.Headers = h
	return v
}
func (v ruleVec) body(n int, chunked bool) ruleVec {
	v.BodyBytes, v.Chunked, v.Method = n, chunked, "POST"
	return v
}
func (v ruleVec) sni(s string) ruleVec { v.SNI = s; return v }
func (v ruleVec) within(min, max time.Duration) ruleVec {
	v.Min, v.Max, v.Timeout = min, max, max+3*time.Second
	return v
}
func (v ruleVec) skip(names ...string) ruleVec { v.Skip = names; return v }
func (v ruleVec) loose() ruleVec               { v.Loose = true; return v }

// both makes the request on port 80 and on port 443.
func both(name, table, host, raw string, want pathrule.VectorWant, mods ...func(ruleVec) ruleVec) []ruleVec {
	var out []ruleVec
	for _, s := range []struct{ scheme, suffix string }{{"http", "/80"}, {"https", "/443"}} {
		v := rq(name+s.suffix, table, s.scheme, host, raw, want)
		for _, m := range mods {
			v = m(v)
		}
		out = append(out, v)
	}
	return out
}

func mod(f func(ruleVec) ruleVec) func(ruleVec) ruleVec { return f }

func served(route, backend, upstream string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: 200, Route: route, Backend: backend, Upstream: upstream}
}

func answered(status int, route, reason string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: status, Route: route, Reason: reason}
}

func redirected(status int, route, location string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: status, Route: route, Location: location, Reason: "rule"}
}

// header changes in wire form: sorted by name, with the names the rule changed
// (lower case) for the default headers to leave alone.
func hdrChanges(set, add map[string]string, remove ...string) (*sdk.ProxyHeaders, []string) {
	pairs := func(m map[string]string) [][2]string {
		var out [][2]string
		for k, v := range m {
			out = append(out, [2]string{k, v})
		}
		sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
		return out
	}
	h := &sdk.ProxyHeaders{Set: pairs(set), Add: pairs(add), Remove: append([]string(nil), remove...)}
	sort.Strings(h.Remove)
	seen := map[string]bool{}
	var names []string
	for _, l := range [][][2]string{h.Set, h.Add} {
		for _, p := range l {
			seen[strings.ToLower(p[0])] = true
		}
	}
	for _, n := range h.Remove {
		seen[strings.ToLower(n)] = true
	}
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return h, names
}

func withHeaders(r sdk.ProxyRoute, set, add map[string]string, remove ...string) sdk.ProxyRoute {
	r.ResponseHeaders, r.NoDefaultHeaders = hdrChanges(set, add, remove...)
	return r
}

func withAllow(r sdk.ProxyRoute, allow ...string) sdk.ProxyRoute {
	r.Allow, r.AllowSet = allow, true
	return r
}

func withAnswer(r sdk.ProxyRoute, status int, location string, keep bool) sdk.ProxyRoute {
	r.Answer = &sdk.ProxyAnswer{Status: status, Location: location, KeepPath: keep}
	return r
}

// shopTable is a table of one host shop.test with TLS on and these routes.
func shopTable(guarded, redirect bool, routes func(bk *ruleBackends) []sdk.ProxyRoute) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := f.tlsHost("shop.test", redirect, false)
		h.Guarded = guarded
		return f.table([]sdk.ProxyHost{h}, routes(bk)...)
	}
}

// --- the groups ---

// inlineRuleGroup returns the requests and tables of a group that the file
// does not hold.
func inlineRuleGroup(group string) ruleGroup {
	switch group {
	case "rules_host_spellings":
		return groupHostSpellings()
	case "rules_rewrite":
		return groupRewrite()
	case "rules_redirect":
		return groupRedirect()
	case "rules_response_headers":
		return groupResponseHeaders()
	case "rules_addresses":
		return groupAddresses()
	case "rules_order":
		return groupOrder()
	case "rules_limits":
		return groupLimits()
	}
	if g, ok := inlineRules2(group); ok { // round 15f-2: proxycases_round15f2.go
		return g
	}
	return ruleGroup{}
}

func groupHostSpellings() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"hosts": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-0", "shop.test", "", "a")}
	})}}
	ok := served("r-0", "a", "/x")
	g.reqs = append(g.reqs, both("host/plain", "hosts", "shop.test", "/x", ok)...)
	g.reqs = append(g.reqs, both("host/upper_case", "hosts", "SHOP.Test", "/x", ok)...)
	g.reqs = append(g.reqs, both("host/trailing_dot", "hosts", "shop.test.", "/x", ok)...)
	g.reqs = append(g.reqs, both("host/upper_trailing_dot", "hosts", "SHOP.TEST.", "/x", ok)...)
	g.reqs = append(g.reqs, rq("host/port_80/80", "hosts", "http", "shop.test:80", "/x", ok))
	g.reqs = append(g.reqs, rq("host/port_443/443", "hosts", "https", "shop.test:443", "/x", ok))
	g.reqs = append(g.reqs, rq("host/other_port/80", "hosts", "http", "Shop.Test.:8443", "/x", ok))
	// SNI against Host: the same key is fine, another host is 421
	g.reqs = append(g.reqs, rq("host/sni_lower_host_upper_dot/443", "hosts", "https", "SHOP.TEST.", "/x", ok).sni("shop.test"))
	g.reqs = append(g.reqs, rq("host/sni_upper_host_lower/443", "hosts", "https", "shop.test", "/x", ok).sni("SHOP.test"))
	g.reqs = append(g.reqs, rq("host/sni_host_mismatch/443", "hosts", "https", "other.test", "/x", answered(421, "", "")).sni("shop.test"))
	g.reqs = append(g.reqs, rq("host/unknown/80", "hosts", "http", "nope.test", "/x", answered(404, "", "")))
	return g
}

func groupRewrite() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"rewrite": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		something := bk.route("r-s", "shop.test", "/something", "b")
		something.Rewrite = "/bubu"
		strip := bk.route("r-t", "shop.test", "/strip", "c")
		strip.Rewrite = "/"
		ws := bk.route("r-w", "shop.test", "/ws", "d")
		ws.Rewrite = "/socket"
		return []sdk.ProxyRoute{bk.route("r-0", "shop.test", "", "a"), something, strip, ws}
	})}}
	add := func(name, raw, backend, route, upstream string) {
		g.reqs = append(g.reqs, both(name, "rewrite", "shop.test", raw, served(route, backend, upstream))...)
	}
	add("rewrite/child_query", "/something/x?a=1", "b", "r-s", "/bubu/x?a=1")
	add("rewrite/path_only", "/something", "b", "r-s", "/bubu")
	add("rewrite/trailing_slash", "/something/", "b", "r-s", "/bubu/")
	add("rewrite/encoded_blank_and_query", "/something/a%20b?q=%20", "b", "r-s", "/bubu/a%20b?q=%20")
	add("rewrite/strip_child", "/strip/x", "c", "r-t", "/x")
	add("rewrite/strip_path", "/strip", "c", "r-t", "/")
	add("rewrite/strip_slash", "/strip/", "c", "r-t", "/")
	add("rewrite/utf8", "/something/%C3%A9", "b", "r-s", "/bubu/%C3%A9")
	add("rewrite/encoded_percent", "/something/a%252fb", "b", "r-s", "/bubu/a%252fb")
	add("rewrite/dot_dot_cleaned", "/something/a/../x", "b", "r-s", "/bubu/x")
	add("rewrite/hex_letter", "/%73omething/x", "b", "r-s", "/bubu/x")
	add("rewrite/other_route_unchanged", "/plain/x", "a", "r-0", "/plain/x")
	// without a rewrite the raw URI goes to the backend as it is (a route is
	// chosen on the cleaned path, what is sent is not cleaned)
	add("rewrite/no_rewrite_raw_uri", "/something/../plain/%41", "a", "r-0", "/something/../plain/%41")
	return g
}

func groupRedirect() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"redirect": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{
			bk.route("r-0", "shop.test", "", "a"),
			withAnswer(bk.route("r-old", "shop.test", "/old", "a"), 302, "/new", true),
			withAnswer(bk.route("r-np", "shop.test", "/np", "a"), 301, "/new", false),
			withAnswer(bk.route("r-ext", "shop.test", "/ext", "a"), 307, "https://example.com/base", true),
			withAnswer(bk.route("r-perm", "shop.test", "/perm", "a"), 308, "https://example.com", true),
			withAnswer(bk.route("r-gone", "shop.test", "/gone", "a"), 404, "", false),
		}
	})}}
	add := func(name, raw string, w pathrule.VectorWant) {
		g.reqs = append(g.reqs, both(name, "redirect", "shop.test", raw, w)...)
	}
	add("redirect/keep_path_child_query", "/old/x?a=1", redirected(302, "r-old", "/new/x?a=1"))
	add("redirect/keep_path_root", "/old", redirected(302, "r-old", "/new"))
	add("redirect/keep_path_slash", "/old/", redirected(302, "r-old", "/new/"))
	add("redirect/keep_path_encoded", "/old/a%20b", redirected(302, "r-old", "/new/a%20b"))
	add("redirect/keep_path_backslash", "/old/a%5Cb", redirected(302, "r-old", "/new/a%5Cb"))
	add("redirect/301_without_keep_path", "/np/x?a=1", redirected(301, "r-np", "/new"))
	add("redirect/307_other_host_path", "/ext/x/y?q=1", redirected(307, "r-ext", "https://example.com/base/x/y?q=1"))
	add("redirect/308_other_host", "/perm", redirected(308, "r-perm", "https://example.com"))
	add("redirect/308_other_host_encoded", "/perm/a%20b", redirected(308, "r-perm", "https://example.com/a%20b"))
	add("redirect/refusal_404", "/gone", answered(404, "r-gone", "rule"))
	add("redirect/refusal_404_child", "/gone/x", answered(404, "r-gone", "rule"))
	add("redirect/other_route_is_served", "/other", served("r-0", "a", "/other"))
	return g
}

func groupResponseHeaders() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"headers": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		ans := withAnswer(bk.route("r-ans", "shop.test", "/ans", "a"), 404, "", false)
		red := withAnswer(bk.route("r-red", "shop.test", "/red", "a"), 302, "/new", false)
		return []sdk.ProxyRoute{
			bk.route("r-0", "shop.test", "", "a"),
			withHeaders(bk.route("r-set", "shop.test", "/set", "a"), map[string]string{"X-Custom": `v=1; q="a b"; p=%41 \ <x>`}, nil),
			withHeaders(bk.route("r-xfo", "shop.test", "/xfo", "a"), map[string]string{"X-Frame-Options": "DENY"}, nil),
			withHeaders(bk.route("r-rm", "shop.test", "/rm", "a"), nil, nil, "X-Content-Type-Options", "X-Secret"),
			withHeaders(bk.route("r-add", "shop.test", "/add", "a"), nil, map[string]string{"X-Multi": "two"}),
			withHeaders(bk.route("r-over", "shop.test", "/over", "a"), map[string]string{"X-Over": "rule"}, nil),
			withHeaders(ans, map[string]string{"X-Marked": "yes"}, nil),
			withHeaders(red, map[string]string{"X-Marked": "yes"}, nil),
			withHeaders(withAllow(bk.route("r-g", "shop.test", "/g", "a"), "10.0.0.0/8"), map[string]string{"X-Marked": "yes"}, nil),
		}
	})}}
	hdr := func(h map[string]string, absent ...string) func(pathrule.VectorWant) pathrule.VectorWant {
		return func(w pathrule.VectorWant) pathrule.VectorWant { w.Headers, w.Absent = h, absent; return w }
	}
	add := func(name, raw string, w pathrule.VectorWant, mods ...func(ruleVec) ruleVec) {
		g.reqs = append(g.reqs, both(name, "headers", "shop.test", raw, w, mods...)...)
	}
	add("headers/default_18a_header", "/plain", hdr(map[string]string{"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff"})(served("r-0", "a", "/plain")))
	add("headers/set_value_byte_for_byte", "/set", hdr(map[string]string{"X-Custom": `v=1; q="a b"; p=%41 \ <x>`})(served("r-set", "a", "/set")))
	add("headers/set_replaces_18a_header", "/xfo", hdr(map[string]string{"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"})(served("r-xfo", "a", "/xfo")))
	add("headers/set_replaces_application_value", "/over", hdr(map[string]string{"X-Over": "rule"})(served("r-over", "a", "/over")),
		mod(func(v ruleVec) ruleVec { return v.hdr("X-Reply-X-Over", "app") }))
	add("headers/add_keeps_application_value", "/add", hdr(map[string]string{"X-Multi": "one, two"})(served("r-add", "a", "/add")),
		mod(func(v ruleVec) ruleVec { return v.hdr("X-Reply-X-Multi", "one") }))
	add("headers/remove_application_and_18a_header", "/rm", hdr(nil, "X-Secret", "X-Content-Type-Options")(served("r-rm", "a", "/rm")),
		mod(func(v ruleVec) ruleVec { return v.hdr("X-Reply-X-Secret", "s") }))
	add("headers/on_the_rules_own_refusal", "/ans", hdr(map[string]string{"X-Marked": "yes"})(answered(404, "r-ans", "rule")))
	add("headers/on_the_rules_own_redirect", "/red", hdr(map[string]string{"X-Marked": "yes"})(redirected(302, "r-red", "/new")))
	add("headers/not_on_the_address_refusal", "/g", hdr(nil, "X-Marked")(answered(403, "r-g", "address")))
	// The host's default security headers are on a rule's own answer as on any
	// answer of the route (a redirect without HSTS is a downgrade), except the
	// names the rule set or removed; HSTS only on HTTPS.
	g.tables["answers"] = func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := f.tlsHost("shop.test", false, true)
		return f.table([]sdk.ProxyHost{h},
			bk.route("r-0", "shop.test", "", "a"),
			withAnswer(bk.route("r-ared", "shop.test", "/red", "a"), 301, "/new", false),
			withAnswer(bk.route("r-aref", "shop.test", "/ref", "a"), 410, "", false),
			withHeaders(withAnswer(bk.route("r-aown", "shop.test", "/own", "a"), 302, "/new", false),
				map[string]string{"X-Frame-Options": "DENY"}, nil, "X-Content-Type-Options"),
		)
	}
	defaults := map[string]string{"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin"}
	withHSTS := func(m map[string]string) map[string]string {
		out := map[string]string{"Strict-Transport-Security": "max-age=31536000"}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	g.reqs = append(g.reqs,
		rq("headers/defaults_on_own_redirect/443", "answers", "https", "shop.test", "/red", hdr(withHSTS(defaults))(redirected(301, "r-ared", "/new"))),
		rq("headers/defaults_on_own_redirect/80", "answers", "http", "shop.test", "/red", hdr(defaults, "Strict-Transport-Security")(redirected(301, "r-ared", "/new"))),
		rq("headers/defaults_on_own_refusal/443", "answers", "https", "shop.test", "/ref", hdr(withHSTS(defaults))(answered(410, "r-aref", "rule"))),
		rq("headers/defaults_on_own_refusal/80", "answers", "http", "shop.test", "/ref", hdr(defaults, "Strict-Transport-Security")(answered(410, "r-aref", "rule"))),
		rq("headers/defaults_skip_names_the_rule_named/443", "answers", "https", "shop.test", "/own",
			hdr(withHSTS(map[string]string{"X-Frame-Options": "DENY", "Referrer-Policy": "strict-origin-when-cross-origin"}), "X-Content-Type-Options")(redirected(302, "r-aown", "/new"))),
	)
	return g
}

func groupAddresses() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"addr": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		var many, manyDeny []string
		for i := 0; i < 31; i++ {
			many = append(many, fmt.Sprintf("10.%d.0.0/16", i))
		}
		for i := 0; i < 32; i++ {
			manyDeny = append(manyDeny, fmt.Sprintf("192.168.%d.0/24", i))
		}
		r32 := withAllow(bk.route("r-r32", "shop.test", "/r32", "a"), append(append([]string{}, many...), "127.0.0.1/32")...)
		r32.Deny = manyDeny
		r32d := bk.route("r-r32d", "shop.test", "/r32d", "a")
		r32d.Deny = append(append([]string{}, many...), "127.0.0.1/32")
		both := withAllow(bk.route("r-both", "shop.test", "/both", "a"), "127.0.0.0/8")
		both.Deny = []string{"127.0.0.1/32"}
		deny := bk.route("r-deny", "shop.test", "/deny", "a")
		deny.Deny = []string{"127.0.0.1/32"}
		return []sdk.ProxyRoute{
			bk.route("r-0", "shop.test", "", "a"),
			withAllow(bk.route("r-ten", "shop.test", "/ten", "a"), "10.0.0.0/8"),
			withAllow(bk.route("r-me", "shop.test", "/me", "a"), "127.0.0.1/32"),
			deny, both,
			withAllow(bk.route("r-all", "shop.test", "/all", "a")), // allow = []: everyone
			withAllow(bk.route("r-v6", "shop.test", "/v6", "a"), "::1/128"),
			r32, r32d,
		}
	})}}
	add := func(name, raw string, w pathrule.VectorWant, mods ...func(ruleVec) ruleVec) {
		g.reqs = append(g.reqs, both(name, "addr", "shop.test", raw, w, mods...)...)
	}
	forged := mod(func(v ruleVec) ruleVec {
		return v.hdr("X-Forwarded-For", "10.1.1.1", "X-Real-IP", "10.1.1.1", "Forwarded", "for=10.1.1.1",
			"True-Client-IP", "10.1.1.1", "CF-Connecting-IP", "10.1.1.1", "X-Client-IP", "10.1.1.1")
	})
	lie := mod(func(v ruleVec) ruleVec { return v.hdr("X-Forwarded-For", "8.8.8.8", "X-Real-IP", "8.8.8.8") })
	add("addr/outside_allow", "/ten", answered(403, "r-ten", "address"))
	add("addr/inside_allow", "/me", served("r-me", "a", "/me"))
	add("addr/in_deny", "/deny", answered(403, "r-deny", "address"))
	add("addr/deny_over_allow", "/both", answered(403, "r-both", "address"))
	add("addr/allow_empty_is_everyone", "/all", served("r-all", "a", "/all"))
	add("addr/ipv4_peer_against_ipv6_range", "/v6", answered(403, "r-v6", "address"))
	add("addr/no_rule", "/free", served("r-0", "a", "/free"))
	add("addr/visitor_headers_do_not_allow", "/ten", answered(403, "r-ten", "address"), forged)
	add("addr/visitor_headers_do_not_deny", "/me", served("r-me", "a", "/me"), lie)
	add("addr/visitor_headers_do_not_deny_second", "/all", served("r-all", "a", "/all"), lie)
	add("addr/32_allow_and_32_deny_allowed", "/r32", served("r-r32", "a", "/r32"))
	add("addr/32_deny_denied", "/r32d", answered(403, "r-r32d", "address"))
	// other peers; the runner skips what the system cannot bind
	g.reqs = append(g.reqs,
		rq("addr/peer_2_outside_allow/443", "addr", "https", "shop.test", "/me", answered(403, "r-me", "address")).peer("127.0.0.2"),
		rq("addr/peer_2_inside_range_not_denied/443", "addr", "https", "shop.test", "/both", served("r-both", "a", "/both")).peer("127.0.0.2"),
		rq("addr/peer_2_inside_range_not_denied/80", "addr", "http", "shop.test", "/both", served("r-both", "a", "/both")).peer("127.0.0.2"),
		rq("addr/peer_2_not_in_deny/443", "addr", "https", "shop.test", "/deny", served("r-deny", "a", "/deny")).peer("127.0.0.2"),
		// a v4-mapped peer is unmapped before the check; on the fake core's IPv4
		// listener it arrives as 127.0.0.1, which gives the same answer
		rq("addr/v4_mapped_peer_allowed/443", "addr", "https", "shop.test", "/me", served("r-me", "a", "/me")).peer("::ffff:127.0.0.1"),
		rq("addr/v4_mapped_peer_denied/443", "addr", "https", "shop.test", "/deny", answered(403, "r-deny", "address")).peer("::ffff:127.0.0.1"),
		rq("addr/ipv6_peer_in_ipv6_range/443", "addr", "https", "shop.test", "/v6", served("r-v6", "a", "/v6")).peer("::1"),
	)
	return g
}

func groupOrder() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{}}
	// A host that redirects to HTTPS and is guarded: the redirect comes before
	// the guard and before any rule answers.
	g.tables["order"] = shopTable(true, true, func(bk *ruleBackends) []sdk.ProxyRoute {
		a := bk.route("r-0", "shop.test", "", "a")
		a.AllowPlainHTTP = false
		adm := withAllow(bk.route("r-adm", "shop.test", "/admin", "b"), "10.0.0.0/8")
		adm.AllowPlainHTTP = false
		return []sdk.ProxyRoute{a, adm}
	})
	loc := "https://shop.test{port}/admin"
	g.reqs = append(g.reqs,
		rq("order/plain_308_before_403/80", "order", "http", "shop.test", "/admin", pathrule.VectorWant{Status: 308, Location: loc}),
		rq("order/https_403/443", "order", "https", "shop.test", "/admin", answered(403, "r-adm", "address")),
		rq("order/plain_308_before_guard/80", "order", "http", "shop.test", "/admin%2fx", pathrule.VectorWant{Status: 308, Location: "https://shop.test{port}/admin%2fx"}),
		rq("order/https_guard_400/443", "order", "https", "shop.test", "/admin%2fx", answered(400, "", "")),
		rq("order/invalid_path_400_before_redirect/80", "order", "http", "shop.test", "/../x", answered(400, "", "")),
		rq("order/invalid_path_400/443", "order", "https", "shop.test", "/../x", answered(400, "", "")),
		rq("order/guard_before_403/443", "order", "https", "shop.test", "/a/../admin", answered(400, "", "")),
	)
	// ACME answers under a deny on the root; the daemon's backend gets it.
	g.tables["order_deny"] = shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		deny := bk.route("r-0", "shop.test", "", "a")
		deny.Deny = []string{"0.0.0.0/0", "::/0"}
		acme := daemonRt("r-acme", "shop.test", "/.well-known/acme-challenge", sdk.DaemonACME)
		acme.PlainOnly, acme.AllowPlainHTTP = true, true
		return []sdk.ProxyRoute{deny, acme}
	})
	g.reqs = append(g.reqs,
		rq("order/acme_under_deny/80", "order_deny", "http", "shop.test", "/.well-known/acme-challenge/tok", pathrule.VectorWant{Status: 200, Backend: "daemon"}),
		rq("order/deny_everyone/80", "order_deny", "http", "shop.test", "/x", answered(403, "r-0", "address")),
		rq("order/deny_everyone/443", "order_deny", "https", "shop.test", "/x", answered(403, "r-0", "address")),
	)
	// The proxies' own locations are not reachable from outside.
	g.tables["order_open"] = shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-0", "shop.test", "", "a"),
			withAnswer(bk.route("r-st", "shop.test", "/st", "a"), 410, "", false)}
	})
	for _, p := range []string{"/.podos-act/rule", "/.podos-act/", "/.podos-tier/x", "/.podos-act/rule?x=1", "/.%70odos-act/rule"} {
		n := strings.NewReplacer("/", "_", ".", "", "?", "_", "%", "").Replace(p)
		g.reqs = append(g.reqs, both("order/internal"+n, "order_open", "shop.test", p, answered(404, "", ""))...)
	}
	g.reqs = append(g.reqs, both("order/own_answer_is_410", "order_open", "shop.test", "/st", answered(410, "r-st", "rule"))...)
	return g
}

func groupLimits() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"limits": shopTable(false, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		body := bk.route("r-body", "shop.test", "/body", "a")
		body.MaxBodyBytes = 1024
		t5 := bk.route("r-t5", "shop.test", "/t5", "a")
		t5.ResponseTimeoutSeconds = 5
		t300 := bk.route("r-t300", "shop.test", "/t300", "a")
		t300.ResponseTimeoutSeconds = 300
		return []sdk.ProxyRoute{bk.route("r-0", "shop.test", "", "a"), body, t5, t300}
	})}}
	chunked := []string{"rules_limits/chunked_body", "body_limit_413"}
	g.reqs = append(g.reqs,
		rq("limits/content_length_over/80", "limits", "http", "shop.test", "/body", answered(413, "r-body", "body_too_large")).body(5000, false),
		rq("limits/content_length_over/443", "limits", "https", "shop.test", "/body", answered(413, "r-body", "body_too_large")).body(5000, false),
		rq("limits/content_length_at_limit/80", "limits", "http", "shop.test", "/body", served("r-body", "a", "/body")).body(1024, false),
		rq("limits/content_length_within/443", "limits", "https", "shop.test", "/body", served("r-body", "a", "/body")).body(512, false),
		rq("limits/chunked_over/80", "limits", "http", "shop.test", "/body", answered(413, "r-body", "body_too_large")).body(5000, true).skip(chunked...).loose(),
		rq("limits/chunked_over/443", "limits", "https", "shop.test", "/body", answered(413, "r-body", "body_too_large")).body(5000, true).skip(chunked...).loose(),
		rq("limits/chunked_within/80", "limits", "http", "shop.test", "/body", served("r-body", "a", "/body")).body(512, true),
		rq("limits/other_route_default/80", "limits", "http", "shop.test", "/x", served("r-0", "a", "/x")).body(5000, false),
		// timeout 5: cut at five seconds (the same on both proxies), a slower answer is 504
		rq("limits/timeout_5_cut/80", "limits", "http", "shop.test", "/t5", answered(504, "r-t5", "response_timeout")).hdr("X-Delay-Ms", "8000").within(4*time.Second, 7500*time.Millisecond).loose(),
		rq("limits/timeout_5_within/80", "limits", "http", "shop.test", "/t5", served("r-t5", "a", "/t5")).hdr("X-Delay-Ms", "2000"),
		// timeout 300: an answer after seven seconds is not cut
		rq("limits/timeout_300_not_cut/443", "limits", "https", "shop.test", "/t300", served("r-t300", "a", "/t300")).hdr("X-Delay-Ms", "7000").within(6*time.Second, 14*time.Second),
	)
	return g
}

// --- rules_rewrite: the vectors, then a WebSocket through a rewrite ---

func caseRulesRewrite(t *testing.T, f *pfx) {
	f.needFeatures(t, "rewrite")
	rr := runRuleGroup(t, f, mustRuleGroup(t, "rules_rewrite"))
	if t.Failed() {
		return
	}
	if rr.current != "rewrite" {
		rr.apply("rewrite")
	}
	d := rr.bk.get("d")
	for _, tls := range []bool{false, true} {
		before := d.count()
		c, br := f.openWS(tls, "shop.test", "/ws/x?k=1")
		if err := echo(c, br, "ping"); err != nil {
			t.Errorf("WebSocket through a rewrite (tls=%v): %v", tls, err)
		}
		if d.count() != before+1 {
			t.Errorf("WebSocket through a rewrite (tls=%v): the backend got %d requests, want 1", tls, d.count()-before)
			continue
		}
		if got := d.last(); got.Path != "/socket/x" || got.Query != "k=1" {
			t.Errorf("WebSocket through a rewrite (tls=%v): the backend saw %s?%s, want /socket/x?k=1", tls, got.Path, got.Query)
		}
	}
}

// --- rules_failure_modes ---

// caseRulesFailureModes: a route whose rule field the plugin refuses is
// closed (503) and named in the answer; the other routes of the table hold; a
// refused exact route does not fall through to a shorter route; rule_routes
// counts the routes loaded with rule fields; a table at the caps applies.
func caseRulesFailureModes(t *testing.T, f *pfx) {
	f.needFeatures(t, "rewrite", "exact", "address", "response_headers")
	a, b := newBackend(t, "a", nil), newBackend(t, "b", nil)
	good := rt("r-good", "shop.test", "/good", b)
	good.Rewrite = "/inner"
	bad := rt("r-bad", "shop.test", "/bad", b)
	bad.Rewrite = "not a path" // refused: blanks
	badAllow := rt("r-badallow", "shop.test", "/badallow", b)
	badAllow.Allow, badAllow.AllowSet = []string{"not-a-range"}, true
	badExact := rt("r-badexact", "shop.test", "/ex", b)
	badExact.Exact, badExact.Rewrite = true, "/x y"
	tbl := f.table([]sdk.ProxyHost{plainHost("shop.test")},
		rt("r-0", "shop.test", "/", a), good, bad, badAllow, badExact)
	ctx, cancel := context30()
	defer cancel()
	out, err := f.core.ProxyApply(ctx, tbl)
	if err != nil {
		t.Fatalf("a table with refused rule fields must apply: %v", err)
	}
	f.waitServing()
	refused := map[string]sdk.ProxyRefusedRoute{}
	for _, r := range out.Refused {
		refused[r.ID] = r
		if len(r.Reason) == 0 || len(r.Reason) > sdk.MaxRefusedReason || r.Field == "" {
			t.Errorf("refused %s: field %q reason %q (1 to %d bytes, a field)", r.ID, r.Field, r.Reason, sdk.MaxRefusedReason)
		}
	}
	for id, field := range map[string]string{"r-bad": "rewrite", "r-badallow": "allow", "r-badexact": "rewrite"} {
		r, ok := refused[id]
		if !ok {
			t.Errorf("route %s is not in refused: %+v", id, out.Refused)
		} else if r.Field != field {
			t.Errorf("refused %s names the field %q, want %q", id, r.Field, field)
		}
	}
	if len(out.Refused) != 3 {
		t.Errorf("refused %+v: want exactly the three closed routes", out.Refused)
	}
	if out.RuleRoutes != 1 {
		t.Errorf("rule_routes %d, want 1 (only r-good was loaded with a rule field)", out.RuleRoutes)
	}
	// the refused routes answer 503 and never fall through to a shorter one
	for _, p := range []string{"/bad", "/bad/x", "/badallow", "/badallow/y", "/ex", "/ex/"} {
		if a := f.get("http", "shop.test", p, nil); a.StatusCode != 503 {
			t.Errorf("%s of a closed route: want 503, got %d %q", p, a.StatusCode, a.Body)
		}
	}
	// exact: the closed exact route covers its own path only
	if a := f.get("http", "shop.test", "/ex/deeper", nil); a.StatusCode != 200 || string(a.Body) != "a" {
		t.Errorf("/ex/deeper is no part of the closed exact route /ex: want 200 from the root route, got %d %q", a.StatusCode, a.Body)
	}
	if a := f.get("http", "shop.test", "/good/x", nil); a.StatusCode != 200 || string(a.Body) != "b" || b.last().Path != "/inner/x" {
		t.Errorf("the good route: want 200 from b at /inner/x, got %d %q at %s", a.StatusCode, a.Body, b.last().Path)
	}
	if a := f.get("http", "shop.test", "/other", nil); a.StatusCode != 200 || string(a.Body) != "a" {
		t.Errorf("an untouched route: want 200 from a, got %d", a.StatusCode)
	}
	if b.count() != 1 {
		t.Errorf("a closed route reached its backend (%d requests, want only the good one)", b.count())
	}
	// the table in force stays through the next apply; a table without refusals has none
	tbl.OperationID, tbl.Routes = "", []sdk.ProxyRoute{rt("r-0", "shop.test", "/", a), good}
	tbl.Generation = 0
	out, err = f.core.ProxyApply(ctx, tbl)
	if err != nil || len(out.Refused) != 0 || out.RuleRoutes != 1 {
		t.Errorf("the next table has no refusal: %+v %v (rule_routes 1)", out, err)
	}
	if a := f.get("http", "shop.test", "/bad/x", nil); a.StatusCode != 200 || string(a.Body) != "a" {
		t.Errorf("/bad/x after the route is gone: want the root route, got %d", a.StatusCode)
	}

	caseTableAtCaps(t, f, a)
}

// caseTableAtCaps applies a table at every cap of protocol 0.3: rules of 8 KiB
// up to 4 MiB of rule bytes, 32 and 32 ranges, 16 header names of 2,048
// bytes, a redirect of 2,048 bytes and a path of 1,024 bytes.
func caseTableAtCaps(t *testing.T, f *pfx, a *backend) {
	t.Helper()
	host := "caps.test"
	var routes []sdk.ProxyRoute
	// the longest value that keeps a rule of 16 headers within the cap of one rule
	setOf := func(v int) map[string]string {
		set := map[string]string{}
		for n := 0; n < pathrule.MaxHeaderNames; n++ {
			set[fmt.Sprintf("X-H%02d", n)] = strings.Repeat("v", v)
		}
		return set
	}
	vlen := 1
	for v := 1; v <= pathrule.MaxHeaderValue; v++ {
		if pathrule.WireBytes(adapter.Fields(withHeaders(rt("x", host, "/"), setOf(v), nil))) > pathrule.MaxRuleBytes {
			break
		}
		vlen = v
	}
	each := pathrule.WireBytes(adapter.Fields(withHeaders(rt("x", host, "/"), setOf(vlen), nil)))
	big := pathrule.MaxTableRuleBytes / each
	bytes := big * each
	for i := 0; i < big; i++ {
		routes = append(routes, withHeaders(rt(fmt.Sprintf("r-big-%d", i), host, fmt.Sprintf("/big%d", i), a), setOf(vlen), nil))
	}
	var allow, deny []string
	for i := 0; i < pathrule.MaxRanges; i++ {
		allow = append(allow, fmt.Sprintf("10.%d.0.0/16", i))
		deny = append(deny, fmt.Sprintf("192.168.%d.0/24", i))
	}
	allow[0] = "127.0.0.1/32"
	ranges := withAllow(rt("r-ranges", host, "/ranges", a), allow...)
	ranges.Deny = deny
	longTo := "https://example.com/" + strings.Repeat("p", pathrule.MaxRedirectBytes-len("https://example.com/"))
	red := withAnswer(rt("r-long-redirect", host, "/long-redirect", a), 302, longTo, false)
	deepPath := strings.Repeat("/a", pathrule.MaxPathBytes/2)
	deep := rt("r-deep", host, deepPath, a)
	deep.Rewrite = "/x"
	routes = append(routes, ranges, red, deep, rt("r-0", host, "/", a))
	for _, r := range routes {
		if ps := pathrule.CheckFields(adapter.Fields(r)); len(ps) > 0 {
			t.Fatalf("sdktest: the table at the caps holds a rule the shared check refuses (%s): %v", r.ID, ps)
		}
	}
	tbl := f.table([]sdk.ProxyHost{plainHost(host)}, routes...)
	ctx, cancel := context30()
	defer cancel()
	out, err := f.core.ProxyApply(ctx, tbl)
	if err != nil {
		t.Fatalf("a table at every cap (%d routes of about 8 KiB, %d bytes of rules) must apply: %v", big, bytes, err)
	}
	if len(out.Refused) != 0 {
		t.Errorf("a table at the caps: refused %+v", out.Refused)
	}
	want := big + 3 // the routes of 8 KiB, ranges, long redirect, deep rewrite
	if out.RuleRoutes != want {
		t.Errorf("a table at the caps: rule_routes %d, want %d", out.RuleRoutes, want)
	}
	f.waitServing()
	get := func(path string) *answer {
		a, err := f.do(f.client(false), "GET", "http", host, path, hdr("Host", host), nil)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return a
	}
	if a := get("/big0"); a.StatusCode != 200 || a.Header.Get("X-H00") == "" || a.Header.Get("X-H15") == "" {
		t.Errorf("/big0 at the cap: want 200 with its 16 headers, got %d", a.StatusCode)
	}
	if a := get(fmt.Sprintf("/big%d", big-1)); a.StatusCode != 200 || a.Header.Get("X-H15") == "" {
		t.Errorf("the last rule route at the cap: got %d", a.StatusCode)
	}
	if a := get("/ranges"); a.StatusCode != 200 {
		t.Errorf("32 allow and 32 deny ranges (peer inside allow): want 200, got %d", a.StatusCode)
	}
	if a := get("/long-redirect/x"); a.StatusCode != 302 || a.Header.Get("Location") != longTo {
		t.Errorf("a redirect of 2,048 bytes: got %d %q", a.StatusCode, a.Header.Get("Location"))
	}
}

// --- rules_refuse_vectors ---

// caseRulesRefuseVectors: the plugin's own check agrees with the vectors:
// every accept vector is applied as a rule and every refuse vector comes back
// in refused with a field the shared check names, closed (503).
func caseRulesRefuseVectors(t *testing.T, f *pfx) {
	v, err := pathrule.LoadVectors(rules15fJSON)
	if err != nil {
		t.Fatal(err)
	}
	b := newBackend(t, "a", nil)
	var routes []sdk.ProxyRoute
	var items []refuseItem
	add := func(name, field string, refuse bool, fl pathrule.Fields) {
		id := fmt.Sprintf("r-v%03d", len(items))
		r := rt(id, "shop.test", fmt.Sprintf("/v%03d", len(items)), b)
		setFields(&r, fl)
		routes = append(routes, r)
		items = append(items, refuseItem{id, name, field, refuse, fl})
	}
	// The vectors of round 15f-2 that need a feature the plugin may not declare
	// yet, an auth record or a long timeout are left to the sdk track: the
	// plugin closes such a route (adapter.SplitRules) and the track lifts that
	// per feature.
	skipped := 0
	for _, a := range v.Accept {
		if round15f2Vector(a.Fields, a.Auth, a.Timeout) {
			skipped++
			continue
		}
		add(a.Name, "", false, a.Fields)
	}
	for _, r := range v.Refuse {
		if round15f2Vector(r.Fields, r.Auth, r.Timeout) {
			skipped++
			continue
		}
		add(r.Name, r.Field, true, r.Fields)
	}
	if skipped > 0 {
		t.Logf("left to rules2_refuse_vectors: %d vectors of round 15f-2 (an auth record, a long timeout or a field of a feature this case does not declare)", skipped)
	}
	tbl := f.table([]sdk.ProxyHost{plainHost("shop.test")}, append(routes, rt("r-0", "shop.test", "/", b))...)
	ctx, cancel := context30()
	defer cancel()
	out, err := f.core.ProxyApply(ctx, tbl)
	if err != nil {
		t.Fatalf("a table with refused rule fields must apply: %v", err)
	}
	f.waitServing()
	refused := map[string]sdk.ProxyRefusedRoute{}
	for _, r := range out.Refused {
		refused[r.ID] = r
	}
	loaded := 0
	for _, it := range items {
		ps := pathrule.CheckFields(it.fields)
		r, isRefused := refused[it.id]
		switch {
		case it.refuse && !isRefused:
			t.Errorf("refuse vector %s: the route was not refused (the shared check says %v)", it.name, ps)
		case !it.refuse && isRefused:
			t.Errorf("accept vector %s: the route was refused: field %q, %s", it.name, r.Field, r.Reason)
		case it.refuse:
			named := false
			for _, p := range ps {
				named = named || p.Field == r.Field
			}
			if !named {
				t.Errorf("refuse vector %s: refused for the field %q; the shared check names %v", it.name, r.Field, ps)
			}
			if len(r.Reason) == 0 || len(r.Reason) > sdk.MaxRefusedReason {
				t.Errorf("refuse vector %s: reason of %d bytes", it.name, len(r.Reason))
			}
		}
		if !it.refuse {
			var rt sdk.ProxyRoute
			setFields(&rt, it.fields)
			if adapter.HasRuleFields(rt) {
				loaded++
			}
		}
	}
	if len(out.Refused) != countRefuse(items) {
		t.Errorf("refused has %d routes, want %d", len(out.Refused), countRefuse(items))
	}
	if out.RuleRoutes != loaded {
		t.Errorf("rule_routes %d, want %d (the accepted routes with rule fields)", out.RuleRoutes, loaded)
	}
	for id := range refused {
		a, err := f.do(f.client(false), "GET", "http", "shop.test", "/"+strings.Replace(id, "r-", "", 1), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.StatusCode != 503 {
			t.Errorf("the refused route %s answers %d, want 503", id, a.StatusCode)
		}
	}
}

// round15f2Vector reports whether an accept or refuse vector holds something
// of round 15f-2: a field of the new features, an auth record or a timeout.
func round15f2Vector(f pathrule.Fields, auth *pathrule.AuthRecord, timeout int) bool {
	return auth != nil || timeout != 0 || len(adapter.FeatureOf(f, 0)) > 0
}

type refuseItem struct {
	id, name, field string
	refuse          bool
	fields          pathrule.Fields
}

func countRefuse(items []refuseItem) int {
	n := 0
	for _, it := range items {
		if it.refuse {
			n++
		}
	}
	return n
}

func context30() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), sdk.ApplyDeadline+5*time.Second)
}
