package main

import "fmt"

// The origin lock (round 14c, PROTOCOL.md 13.15) on the two public frontends.
// A host marked proxied has the flag "l" (lock) or "o" (open) in the hosts map;
// the prefixes are the map `sources` (an ip map, pushed at runtime like the
// others: a changed list is no reload).
//
//  1. The peer is `fc_src`, the connection's own address: never `src`, which
//     set-src below changes (and which a later request of a kept-alive
//     connection must not inherit). HAProxy reads a v4-mapped peer as IPv4.
//  2. A peer outside a `lock` host: 403 with the fixed body and the reason
//     origin_lock, before the redirect, the case check, the password and the
//     rules. The route the path would take is kept in txn.id, so the request
//     line is that route's. The 421 (Host against the SNI) and the 404 of an
//     unknown host (no host key) come before it, as the rules stand.
//  3. A peer inside a marked host: the visitor header exactly once, one bare
//     address, else 400 (the header was read before strip_headers took it, into
//     txn.vh and txn.vhc); then set-src makes it the client for everything below.
//     Not for a route to the daemon and not for a route of no host (the ACME
//     path): they keep the peer (P2).
//  4. A peer outside an `open` host, and any host that is not marked: the peer
//     is the client; the names of strip_headers remove the visitor header.

// lockRules is placed right after the route lookup of a public frontend.
func lockRules(r func(string), ret func(int, string, string) string, l layout) {
	known := `{ var(txn.hk) -m found }`
	r(`http-request set-var(txn.mk) int(1) if ` + known + ` { var(txn.hf) -m sub l }`)
	r(`http-request set-var(txn.mk) int(1) if ` + known + ` { var(txn.hf) -m sub o }`)
	// map_ip may read a 6to4 (2002::/16) or IPv4-compatible (::/96) peer as its
	// embedded IPv4 address, so such a peer is never inside (it is no source of
	// a provider). A mapped peer (::ffff:a.b.c.d is outside ::/96) keeps
	// matching its IPv4 as before; a real IPv6 range such as 2606:4700::/32
	// still matches.
	r(fmt.Sprintf(`http-request set-var(txn.mi) int(1) if { var(txn.mk) -m found } !{ fc_src -m ip 2002::/16 } !{ fc_src -m ip ::/96 } { fc_src,map_ip(%s) -m found }`, l.mapPath("sources")))
	deny := `if { var(txn.mk) -m found } !{ var(txn.mi) -m found } { var(txn.hf) -m sub l }`
	r(`http-request set-var(txn.n) str(origin_lock) ` + deny)
	r(`http-request return status 403 content-type text/plain string "403 Forbidden" ` + deny)
	// the visitor header is read for the services of a marked host only
	r(fmt.Sprintf(`http-request set-var(txn.rv) int(1) if { var(txn.mi) -m found } !{ var(txn.am) -m found } !{ var(txn.id),map(%s) -m found }`, l.mapPath("daemon")))
	bad := func(cond string) {
		r(`http-request set-var(txn.n) str(bad_request) if { var(txn.rv) -m found } ` + cond)
		r(ret(400, "bad request", `if { var(txn.rv) -m found } `+cond))
	}
	bad(`!{ var(txn.vhc) -m int eq 1 }`)
	bad(fmt.Sprintf(`!{ var(txn.vh) -m reg "%s" }`, visitorPattern))
	r(`http-request set-var(txn.peerhex) fc_src,hex if { var(txn.rv) -m found }`)
	r(`http-request set-src var(txn.vh) if { var(txn.rv) -m found }`)
	// set-src ignores a value that is no address: src is then still the peer.
	// A visitor that is an address and equals the peer is served.
	bad(`{ src,hex,strcmp(txn.peerhex) eq 0 } !{ var(txn.vh) -m ip 0.0.0.0/0 } !{ var(txn.vh) -m ip ::/0 }`)
	r(`http-request set-var(txn.client) src,regsub(^::ffff:,) if { var(txn.rv) -m found }`)
}
