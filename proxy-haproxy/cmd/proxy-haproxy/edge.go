package main

import (
	"fmt"
	"net/netip"
	"strings"
)

// The edge listener (protocol 0.4, PROTOCOL.md 13.14): a third inherited
// socket (descriptor 5) that a provider's tunnel reaches. It is served by the
// same rules as the public frontends (conf.go: one request path, with three
// differences switched on `edge` there), and these rules of its own:
//
//  1. the peer first: `src` is the socket's peer (no accept-proxy, and no
//     set-src before the lookup), the host is the public frontends' host key
//     (txn.host), and "PEER|HOST" must be a line of the map `edge`: else 421;
//     a Host with a port is 421 too;
//  2. the route maps are routeedge and exactedge, which hold EVERY route of an
//     edge host (so that the longest path wins as on 443); a route that has no
//     backend to serve (to_daemon, plain_only) has the value "!ID" and answers
//     421, as does a hit of the ACME map;
//  3. the visitor header, exactly one line with one bare address, else 400; only
//     then set-src makes it the client for everything below, and the names of
//     strip_headers go.
//
// The address checks are written here, and the result is verified by HAProxy
// itself: set-src ignores a value that is no address, so a request whose `src`
// did not change is refused (a visitor that equals the peer is never right).

// ipv4Octet is one decimal octet without a leading zero.
const ipv4Octet = `(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

// visitorPattern: an IPv4 address, or a bare IPv6 address (hex groups, colons,
// and an IPv4 tail). No list, port, bracket, zone, space, slash or leading
// zero of an IPv4 octet. IPv6 is checked loosely here (HAProxy's own parser has
// the last word, see visitorRules) and is limited to 45 characters.
var visitorPattern = fmt.Sprintf(`^(%[1]s([.]%[1]s){3}|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]{1,44}|[0-9A-Fa-f:]{2,39}:%[1]s([.]%[1]s){3})\$`, ipv4Octet)

// edgeHostLookup is rule 1; the caller has computed txn.host.
func edgeHostLookup(r func(string), ret func(int, string, string) string, l layout) {
	r(`http-request set-var-fmt(txn.ep) "%[src]|%[var(txn.host)]"`)
	r(ret(421, "misdirected request", `if { req.hdr(host) -m sub : }`))
	r(ret(421, "misdirected request", fmt.Sprintf(`unless { var(txn.ep),map_str(%s) -m found }`, l.mapPath("edge"))))
}

// edgeRouteRules is rule 2 (after the route lookup): an ACME path, and a route
// that must not be served here, answer 421 and are no route's request.
func edgeRouteRules(r func(string), ret func(int, string, string) string) {
	r(`http-request set-var(txn.eb) int(1) if { var(txn.id) -m beg ! }`)
	r(`http-request unset-var(txn.id) if { var(txn.eb) -m found }`)
	r(ret(421, "misdirected request", `if { var(txn.eb) -m found }`))
}

// visitorRules is rule 3. header is the checked lower-case name.
func visitorRules(r func(string), ret func(int, string, string) string, header string) {
	bad := func(cond string) {
		r(`http-request set-var(txn.n) str(bad_request) ` + cond)
		r(ret(400, "bad request", cond))
	}
	bad(fmt.Sprintf(`if !{ req.fhdr_cnt(%s) eq 1 }`, header))
	bad(fmt.Sprintf(`unless { req.fhdr(%s) -m reg "%s" }`, header, visitorPattern))
	r(`http-request set-var(txn.peerhex) src,hex`)
	r(fmt.Sprintf(`http-request set-src req.fhdr(%s)`, header))
	bad(`if { src,hex,strcmp(txn.peerhex) eq 0 }`)
}

// edgeMinimal is the frontend of an edge listener whose table has no `edge`
// section: nothing is served.
func edgeMinimal(b *strings.Builder, bind string) {
	fmt.Fprintf(b, "frontend fe_edge from fdef\n    %s\n    http-request return status 421 content-type text/plain string \"misdirected request\\n\"\n\n", bind)
}

// checkEdgePeer reads a host's edge_peer: an IPv4 address in its plain form.
func checkEdgePeer(s string) (string, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || a.IsUnspecified() {
		return "", fmt.Errorf("edge_peer %q is not an IPv4 address", s)
	}
	return a.String(), nil
}
