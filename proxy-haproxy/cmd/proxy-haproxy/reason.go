package main

import (
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

// reasonOf says why a request failed, in the closed words of sdk.Reasons, from
// what HAProxy logs. Nothing here is wired yet: the 499 rule lives in the
// SHARED adapter (internal/adapter/lines.go: status 0 or below, or 400 with
// termination state CR or CH, becomes 499), so the join calls this function
// from there. The arguments are the values AFTER that rule:
//
//	status  the status as the adapter holds it (499 for a client that left)
//	flags   the termination state %ts, two characters ("sH", "PR", "--")
//	backend the server's address, "" (or "-", "-:-") when none was chosen
//
// Mapping (design 2.2 with review change 5), first match wins:
//
//	status 499 and a C flag                      client_closed (a 499 of the application: none)
//	status 503, no server                        no_backend   (flags are SC for NOSRV: no_backend wins)
//	SC                                           connect_refused
//	sH                                           response_timeout
//	SH, and SD with status 502 or above          backend_closed
//	PH with status 502 (invalid answer)          backend_closed
//	proxy-made (P or L, then R) and status 413   body_too_large
//
// Proxy-made: the design says PR for both; HAProxy's own `http-request return`
// (which this configuration uses for 400 and 413) may be logged as LR, a
// refused request line or header as PR. Both are taken; the real proxy decides
// (conformance cases). Every other combination has no reason (""): a 502 the
// application sent itself, a 408, a 500, a 200 with "SD", and sC (connect
// timeout), which has no conformance case yet. bad_request is promised only for
// a 400 the plugin's own rules make (the log key n); a 400 of HAProxy's parser
// has none (PROTOCOL.md 13.10).
func reasonOf(status int, flags string, backend string) string {
	if status == 499 {
		// A 499 the application sent itself has no C flag; only a client abort does.
		if strings.HasPrefix(flags, "C") {
			return sdk.ReasonClientClosed
		}
		return ""
	}
	noServer := backend == "" || backend == "-" || backend == "-:-"
	if status == 503 && noServer {
		return sdk.ReasonNoBackend
	}
	if len(flags) < 2 {
		return ""
	}
	switch flags[:2] {
	case "SC":
		return sdk.ReasonConnectRefused
	case "sH":
		return sdk.ReasonResponseTimeout
	case "SH":
		return sdk.ReasonBackendClosed
	case "SD":
		// In the data phase after a 2xx or 3xx the answer was sent: nginx gives
		// no reason there, so neither does HAProxy.
		if status >= 502 {
			return sdk.ReasonBackendClosed
		}
	case "PH":
		// The proxy blocked the server's answer as invalid (a header line
		// without a colon, say) and made the 502 itself; nginx calls that
		// backend_closed too (conformance: backend_closed_invalid_answer).
		if status == 502 {
			return sdk.ReasonBackendClosed
		}
	case "PR", "LR":
		// bad_request, address and rule are not given here: the rules that
		// answer 400 or 403 or a rule's own answer name them in the log key n.
		// A request line or header HAProxy itself refuses stands before the
		// route is known, and such a line is never sent.
		if status == 413 {
			return sdk.ReasonBodyTooLarge
		}
	}
	return ""
}
