// Package pathrule is the one definition of how Ulvo matches a request path
// against the rules of a route, and of what a rule may hold. The core, the
// path tester and both proxy plugins call it (the plugins hold a copy of
// these files, byte for byte, and the shared test vectors in testdata keep
// the two copies and every proxy to the same answers).
//
// It uses the standard library only, so that the manifest may import it.
package pathrule

// Rule is a rule as written: the manifest's form, the row's JSON, the API body.
type Rule struct {
	Match           string    `json:"match,omitempty"` // "", "prefix", "exact"
	Service         string    `json:"service,omitempty"`
	Rewrite         string    `json:"rewrite,omitempty"` // "/" strips
	Status          int       `json:"status,omitempty"`
	Redirect        *Redirect `json:"redirect,omitempty"`
	ResponseHeaders *Headers  `json:"response_headers,omitempty"`
	Allow           *[]string `json:"allow,omitempty"` // nil: not set; empty: everyone
	Deny            *[]string `json:"deny,omitempty"`
	MaxBody         string    `json:"max_body,omitempty"` // the manifest's size spelling
	Timeout         int       `json:"timeout,omitempty"`  // seconds: 5, 15, 60, 300 or 3600 (see CheckLongTimeout)

	// Round 15f-2.
	BasicAuth      *BasicAuth  `json:"basic_auth,omitempty"`      // JSON false: Off
	Rate           string      `json:"rate,omitempty"`            // "N/s", "N/m", "off"
	MaxRequests    *int        `json:"max_requests,omitempty"`    // 0: off (ends an inherited one)
	Cookies        *Cookies    `json:"cookies,omitempty"`         // {}: ends an inherited one
	RequestHeaders *ReqHeaders `json:"request_headers,omitempty"` // {}: ends an inherited one
}

// Redirect is the object form of a rule's redirect. The manifest also accepts
// a bare string for To; the JSON form is always the object.
type Redirect struct {
	To       string `json:"to"`
	Status   int    `json:"status,omitempty"`    // 0 is 302
	KeepPath *bool  `json:"keep_path,omitempty"` // nil is true
}

// Headers are the response header changes of a rule.
type Headers struct {
	Set    map[string]string `json:"set,omitempty"`
	Add    map[string]string `json:"add,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

// Fields is the resolved form of one route's rule: what the wire carries. The
// JSON names are the wire's (and the vectors').
type Fields struct {
	Exact            bool         `json:"exact,omitempty"`
	Rewrite          string       `json:"rewrite,omitempty"` // "" none; else a path, "/" strips
	Answer           *Answer      `json:"answer,omitempty"`
	ResponseHeaders  *WireHeaders `json:"response_headers,omitempty"`
	NoDefaultHeaders []string     `json:"no_default_headers,omitempty"`
	Allow            []string     `json:"allow,omitempty"` // canonical ranges; AllowSet tells nil from empty
	AllowSet         bool         `json:"allow_set,omitempty"`
	Deny             []string     `json:"deny,omitempty"`

	// Round 15f-2, the wire's names.
	Auth           string          `json:"auth,omitempty"` // id of an entry of the table's auth list ("a-...")
	Rate           *RateLimit      `json:"rate,omitempty"`
	MaxRequests    *InFlight       `json:"max_requests,omitempty"`
	Cookies        *Cookies        `json:"cookies,omitempty"` // nil or all false: none
	RequestHeaders *WireReqHeaders `json:"request_headers,omitempty"`
}

// Answer is a route's own answer: a refusal (Location empty, a status of 400
// or more) or a redirect (Location set, status 301, 302, 307 or 308).
type Answer struct {
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	KeepPath bool   `json:"keep_path,omitempty"`
}

// WireHeaders are response header changes in wire form, each list sorted by
// name.
type WireHeaders struct {
	Set    [][2]string `json:"set,omitempty"`
	Add    [][2]string `json:"add,omitempty"`
	Remove []string    `json:"remove,omitempty"`
}

// Problem is one thing wrong with a rule. Field is the name the manifest
// uses, for example "redirect.to"; "" is the rule as a whole.
type Problem struct {
	Field string `json:"field"`
	Text  string `json:"text"`
}

// Match kinds.
const (
	MatchPrefix = "prefix"
	MatchExact  = "exact"
)

// Limits of protocol 0.3, all counted in bytes or entries.
const (
	MaxRuleBytes      = 8 << 10   // one rule in wire form
	MaxEnvRoutes      = 256       // routes with rule fields in one environment
	MaxEnvRuleBytes   = 256 << 10 // rule bytes of one environment (repeated behind each domain)
	MaxTableRuleBytes = 4 << 20   // rule bytes of the whole table
	MaxRanges         = 32        // allow and deny, each
	MaxHeaderNames    = 16        // names of response_headers in one rule
	MaxHeaderValue    = 2048
	MaxRedirectBytes  = 2048
	MaxTimeoutSeconds = 3600 // the last of Timeouts; 3600 needs max_requests (CheckLongTimeout)
	MaxPathBytes      = 1024
	MaxBodyBytes      = int64(16) << 30
)

// Timeouts lists the values of a rule's timeout (seconds). nginx can only
// take steps, so the rule takes the steps on both proxies.
var Timeouts = []int{5, 15, 60, 300, 3600}

// ClosedResponseHeaders lists, in lower case, the response header names a rule
// may not set, add or remove. Any name that starts with "ulvo-" is refused
// as well (a prefix rule, see [ClosedHeader]).
var ClosedResponseHeaders = []string{
	"connection", "content-length", "host", "keep-alive", "proxy-authenticate",
	"set-cookie", "strict-transport-security", "trailer", "transfer-encoding",
	"upgrade", "www-authenticate",
}

// Features is the closed set of rule features a proxy plugin declares in its
// hello.
var Features = []string{"exact", "rewrite", "answer", "response_headers", "address", "guard",
	"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout", "weights",
	"edge", "lock", "console", "wake"} // edge, lock, console and wake (protocol 0.4) are no rule features: they are optional, and listed so a hello that names them is in the closed set

// Prefixes that no rule or domain entry may use.
const (
	ReservedPrefix = "/.ulvo-"
	ACMEPrefix     = "/.well-known/acme-challenge"
)
