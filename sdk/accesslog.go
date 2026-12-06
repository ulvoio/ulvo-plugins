package sdk

// The access log of the request line (round 15e; PROTOCOL.md sections 13.10
// and 13.11). Everything here is additive in protocol 0.2. The core mirrors
// these names in internal/plugin/proxywire/accesslog.go; the two files hold
// the same values.

// Values of ProxyRoute.Access: what the proxy sends of the route's request
// lines. The core applies its own settings to every line it receives and
// never trusts that the plugin did; this only lets the plugin avoid sending.
// The empty value is AccessAll.
const (
	AccessAll    = "all"    // every line
	AccessErrors = "errors" // only status 400 and above, or a line with a reason
	AccessOff    = "off"    // no request line (the counters still count the request)
)

// Values of ProxyLine.Reason, a closed list: why a request failed, in the
// same words for every proxy. A proxy sets a reason only when it can tell
// it for certain; otherwise the field is left out. The core keeps a reason
// only if it is in this list.
const (
	ReasonNoBackend       = "no_backend"       // no replica is running
	ReasonConnectRefused  = "connect_refused"  // the replica refused the connection
	ReasonConnectTimeout  = "connect_timeout"  // the replica did not accept in time
	ReasonResponseTimeout = "response_timeout" // no answer in time
	ReasonBackendClosed   = "backend_closed"   // the replica closed the connection
	ReasonBodyTooLarge    = "body_too_large"   // the body was over the limit
	ReasonBadRequest      = "bad_request"      // a 400 of the plugin's own rules (guarded host, invalid path); a 400 of the proxy's parser may carry it or none
	ReasonClientClosed    = "client_closed"    // the visitor left before the answer
	ReasonRefused         = "refused"          // a rule refused it (reserved)
	ReasonRule            = "rule"             // the route's own status or redirect answered (0.3)
	ReasonAddress         = "address"          // the peer's address is not allowed by the route (0.3)
	ReasonPassword        = "password"         // 401 without Basic credentials, or 429 for a locked client (0.3, round 15f-2)
	ReasonPasswordWrong   = "password_wrong"   // 401 for a counted failure: a Basic value was sent and was unreadable, too long, of an unknown user or wrong (round 15f-2)
	ReasonRate            = "rate"             // 429: the client is over the route's rate (0.3, round 15f-2)
	ReasonBusy            = "busy"             // 503: the route's requests in flight are at their limit (0.3, round 15f-2)
	ReasonOriginLock      = "origin_lock"      // 403: a peer outside edge.sources asked for a host marked proxied "lock" (feature "lock", PROTOCOL.md 13.15)
	ReasonWakeTimeout     = "wake_timeout"     // 503/504: the replica did not come up in time (feature "wake", round 11a)
	ReasonWakeRefused     = "wake_refused"     // 503: the core refused to start the replica (feature "wake", round 11a)
)

// Reasons lists the closed set of reasons.
var Reasons = [...]string{
	ReasonNoBackend, ReasonConnectRefused, ReasonConnectTimeout, ReasonResponseTimeout,
	ReasonBackendClosed, ReasonBodyTooLarge, ReasonBadRequest, ReasonClientClosed, ReasonRefused,
	ReasonRule, ReasonAddress, ReasonPassword, ReasonPasswordWrong, ReasonRate, ReasonBusy,
	ReasonOriginLock, ReasonWakeTimeout, ReasonWakeRefused,
}

// Bounds, in bytes, of the text of a request line. The proxy cuts to them
// (at a character boundary); the core cuts again.
const (
	MaxPathBytes      = 512
	MaxUserAgentBytes = 256
	MaxRefererBytes   = 128 // the referer is "scheme://host" only
	MaxHostBytes      = 253
	// LogLineBytes is the size of the adapter's read buffer for one log
	// line and of HAProxy's log line length (log ... len). The new text fields
	// go after the prefix of the line (adapter/lines.go).
	LogLineBytes = 8192
)
