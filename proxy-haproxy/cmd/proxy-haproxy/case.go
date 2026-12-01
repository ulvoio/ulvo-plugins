package main

import "fmt"

// Round 15f-3: a path in another case beside a guard (PROTOCOL.md 13.12). On a
// guarded host with at least one route that carries guards (host flag "c"), the
// request's cleaned path is folded and looked up in the map "guard", the
// guarding routes of the host under their FOLDED paths:
//
//	prefix guard   HOST/folded/path/   value: the length of the written path
//	exact guard    =HOST/folded/path|  the same
//
// (the prefix lookup is map_beg, which picks the longest key, as for the route
// maps; "=" and "|" cannot meet the other kind: a host never begins with "=",
// and a cleaned path has no "|", it would be %7C). The request is answered 400
// when a guard longer than the route that matched as written (map glen, the
// length of every route of such a host; -1 when none matched) covers the folded
// path. A guard that also covers the path as written is never longer than the
// route that matched as written, so "covers as written" needs no test of its
// own, and the longest folded guard decides for all of them: route paths hold
// only unreserved ASCII bytes, so a guard's folded path is as long as the
// written one.
//
// The fold is on the encoded cleaned path (txn.kk): the escapes of the four
// byte sequences of pathrule.Fold become the letter, then ASCII lower case;
// HAProxy's `lower` is tolower() in the C locale (checked: "%DF", "%C3%84" and
// every other escape stay, only A-Z change). A host without a guarding route
// does none of it: the first rule meets a false condition and the others a
// variable that is not set.

const (
	guardExactMark = "="
	guardEnd       = "|"
	// the converters of the fold, in the order of the byte sequences of Fold
	foldChain = `regsub(%C4%B[01],i,g),regsub(%C5%BF,s,g),regsub(%E2%84%AA,k,g),lower`
)

// pathLen is the length a route's path has for the length rule: the root is 0.
func pathLen(p string) int {
	if p == "/" {
		return 0
	}
	return len(p)
}

func frontendCase(r func(string), l layout) {
	gm := l.mapPath("guard")
	r(`http-request set-var(txn.gk) var(txn.kk),` + foldChain + ` if { var(txn.hf) -m sub c } !{ var(txn.am) -m found } !{ var(txn.ab) -m found }`)
	r(`http-request set-var(txn.gm) int(-1) if { var(txn.gk) -m found }`)
	r(fmt.Sprintf(`http-request set-var(txn.gm) var(txn.id),map_str_int(%s,-1) if { var(txn.gk) -m found } { var(txn.id) -m found }`, l.mapPath("glen")))
	r(`http-request set-var-fmt(txn.gp) "%[var(txn.hk)]%[var(txn.gk)]/" if { var(txn.gk) -m found }`)
	r(`http-request set-var-fmt(txn.gx) "=%[var(txn.hk)]%[var(txn.gk)]|" if { var(txn.gk) -m found }`)
	r(fmt.Sprintf(`http-request set-var(txn.ab) int(1) if { var(txn.gk) -m found } { var(txn.gp),map_beg_int(%s,-1),sub(txn.gm) gt 0 }`, gm))
	r(fmt.Sprintf(`http-request set-var(txn.ab) int(1) if { var(txn.gk) -m found } { var(txn.gx),map_beg_int(%s,-1),sub(txn.gm) gt 0 }`, gm))
}
