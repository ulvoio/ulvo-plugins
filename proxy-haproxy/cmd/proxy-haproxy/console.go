package main

import "fmt"

// The console route (round 14d, feature console, PROTOCOL.md 13.16): on the edge
// listener the daemon route of key "server" of an edge host is served, and the
// daemon gets Podos-Via: edge and Podos-Access, the value of the one
// Cf-Access-Jwt-Assertion line. On every other frontend and route neither
// header is ever sent: both are deleted first, always.
//
// txn.ce marks the console request; txn.aj holds the token (set only for one
// line that has the characters of a JWT and at most 8192 bytes). The header is
// read BEFORE strip_headers takes it. Neither variable is in the log format.

// consoleRules is placed on the edge frontend right after the visitor header's
// rules and before strip_headers.
func consoleRules(r func(string), ret func(int, string, string) string, l layout) {
	const hdr = "cf-access-jwt-assertion"
	r(fmt.Sprintf(`http-request set-var(txn.ce) int(1) if { var(txn.id),map(%s) -m str server }`, l.mapPath("daemon")))
	r(`http-request set-var(txn.n) str(bad_request) if { var(txn.ce) -m found } ` + fmt.Sprintf(`{ req.fhdr_cnt(%s) gt 1 }`, hdr))
	r(ret(400, "bad request", fmt.Sprintf(`if { var(txn.ce) -m found } { req.fhdr_cnt(%s) gt 1 }`, hdr)))
	r(fmt.Sprintf(`http-request set-var(txn.aj) req.fhdr(%[1]s) if { var(txn.ce) -m found } { req.fhdr_cnt(%[1]s) eq 1 } { req.fhdr(%[1]s) -m reg "^[A-Za-z0-9._-]{1,8192}\$" }`, hdr))
}

// consoleHeaders deletes both headers on every frontend; the edge frontend then
// sets them for a console request.
func consoleHeaders(r func(string), edge bool) {
	r(`http-request del-header Podos-Via`)
	r(`http-request del-header Podos-Access`)
	if edge {
		r(`http-request set-header Podos-Via edge if { var(txn.ce) -m found } { var(txn.dk) -m str server }`)
		r(`http-request set-header Podos-Access %[var(txn.aj)] if { var(txn.ce) -m found } { var(txn.dk) -m str server } { var(txn.aj) -m found }`)
	}
}
