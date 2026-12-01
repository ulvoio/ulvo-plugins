package pathrule

// Rate, in-flight limits, cookies, request headers and the rules of the
// answers of round 15f-2.

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Limits of round 15f-2.
const (
	MaxUsers              = 16
	MaxEnvAuthRecords     = 32
	MaxServerAuthRecords  = 256
	MaxAuthRecordBytes    = 2200 // its JSON on the wire; the zones are sized from it
	MaxDecodedCred        = 512
	MaxRateRequests       = 100000
	MaxInFlight           = 10000
	MaxLongInFlight       = 100  // a route with timeout 3600
	MaxEnvLongInFlight    = 512  // sum over an environment's origins with timeout 3600
	MaxServerLongInFlight = 1024 // sum over the server
	MaxReqHeaderValue     = 1024
	AuthFailures          = 10  // per record and client /32 or /64
	AuthFailures48        = 100 // per record and IPv6 /48
	AuthWindowSeconds     = 60
	GuessAlarmPerMinute   = 300 // per record, all clients; locks nobody
	ReloadsPerHour        = 6
	MinPassword           = 16
	MaxPassword           = 256
	StrongPassword        = 24 // under it: the warning
	DefaultRealm          = "Private"
	LongTimeout           = 3600
	// MaxPlainTimeout is the longest response timeout a route may have without
	// the long timeout: every value over it is the long timeout (it needs
	// max_requests and the feature), whatever proxy tier it would be rounded to.
	MaxPlainTimeout = 300
)

// Cookies are the flags a rule adds to the Set-Cookie lines of an answer. {}
// ends an inherited value.
type Cookies struct {
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	SameSite string `json:"same_site,omitempty"` // "", "lax", "strict", "none"
}

// ReqHeaders are the request header changes of a rule as written.
type ReqHeaders struct {
	Set    map[string]string `json:"set,omitempty"`
	Remove []string          `json:"remove,omitempty"`
}

// WireReqHeaders are request header changes in wire form: canonical names of
// [RequestHeaderNames], each list sorted by name.
type WireReqHeaders struct {
	Set    [][2]string `json:"set,omitempty"`
	Remove []string    `json:"remove,omitempty"`
}

// RateLimit is a route's rate on the wire. ID is the origin route's id, so
// routes that inherit one rate share its counters.
type RateLimit struct {
	ID         string `json:"id"`          // "r-..."
	Requests   int    `json:"requests"`    // 1..100000
	PerSeconds int    `json:"per_seconds"` // 1 or 60
}

// InFlight is a route's limit of requests in flight on the wire; ID is the
// origin route's id.
type InFlight struct {
	ID       string `json:"id"`
	Requests int    `json:"requests"` // 1..10000
}

// ReqMode says what a rule may do with a request header.
type ReqMode int

const (
	SetOrRemove ReqMode = iota
	RemoveOnly
)

// ReqDefault says what happens to a request header when no rule says
// anything.
type ReqDefault int

const (
	DefaultRemove ReqDefault = iota // removed (an untrusted header)
	DefaultPass                     // passed as the visitor sent it
)

// ReqHeaderName is one name of the closed list of request headers.
type ReqHeaderName struct {
	Name    string // canonical
	Mode    ReqMode
	Default ReqDefault
}

// RequestHeaderNames is the closed list of request header names a rule may
// change; the order is the slot number of both proxies' configuration.
var RequestHeaderNames = []ReqHeaderName{
	{"X-Forwarded-Prefix", SetOrRemove, DefaultRemove}, {"X-Forwarded-Port", SetOrRemove, DefaultRemove},
	{"X-Forwarded-Ssl", SetOrRemove, DefaultRemove}, {"Front-End-Https", SetOrRemove, DefaultRemove},
	{"X-Script-Name", SetOrRemove, DefaultRemove},
	{"Accept-Encoding", SetOrRemove, DefaultPass}, {"Accept-Language", SetOrRemove, DefaultPass},
	{"User-Agent", SetOrRemove, DefaultPass}, {"Cache-Control", SetOrRemove, DefaultPass},
	{"X-Requested-With", SetOrRemove, DefaultPass},
	{"Authorization", RemoveOnly, DefaultPass}, {"Cookie", RemoveOnly, DefaultPass},
	{"Referer", RemoveOnly, DefaultPass}, {"If-None-Match", RemoveOnly, DefaultPass},
	{"If-Modified-Since", RemoveOnly, DefaultPass},
}

// ClosedRequestHeaders lists, in lower case, the request header names a rule
// may never change: hop-by-hop headers, the framing and routing ones, Origin,
// the names the proxy sets itself and the untrusted names that are not on
// [RequestHeaderNames]. "podos-" and "sec-websocket-" are prefix rules (see
// [ClosedRequestHeader]).
var ClosedRequestHeaders = []string{
	"connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
	"proxy-connection", "proxy-authorization",
	"host", "content-length", "expect", "http2-settings", "origin",
	"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-request-id", "forwarded", "x-real-ip",
	"x-forwarded-server", "x-forwarded-scheme", "true-client-ip", "x-client-ip", "x-original-url",
	"x-rewrite-url", "x-originating-ip",
}

// ClosedRequestHeader reports whether a request header name (any case) is on
// the closed list or starts with "podos-" or "sec-websocket-".
func ClosedRequestHeader(name string) bool {
	l := strings.ToLower(name)
	return strings.HasPrefix(l, "podos-") || strings.HasPrefix(l, "sec-websocket-") || slices.Contains(ClosedRequestHeaders, l)
}

// RequestHeaderName finds a name of the list, in any case.
func RequestHeaderName(name string) (ReqHeaderName, bool) {
	for _, n := range RequestHeaderNames {
		if equalFold(n.Name, name) {
			return n, true
		}
	}
	return ReqHeaderName{}, false
}

// ClientKeys are the keys a client is counted under, from the socket's peer
// (an IPv4-mapped address counts as its IPv4): an IPv4 address gives its 4
// bytes as 8 hex digits and no /48 key; an IPv6 address gives its /64 as 16
// hex digits and its /48 as 12. The zero address gives "" and "".
func ClientKeys(peer netip.Addr) (k64, k48 string) {
	if !peer.IsValid() {
		return "", ""
	}
	p := Peer(peer)
	if p.Is4() {
		b := p.As4()
		return hex.EncodeToString(b[:]), ""
	}
	b := p.As16()
	return hex.EncodeToString(b[:8]), hex.EncodeToString(b[:6])
}

// Window gives the number of the fixed window that holds unix (seconds) for
// windows of per seconds, and the seconds left of it (1 to per), which is the
// Retry-After of a refusal. A per under 1 gives 0 and 0.
func Window(unix int64, per int) (n int64, retryAfter int) {
	if per < 1 {
		return 0, 0
	}
	p := int64(per)
	n = unix / p
	rem := unix % p
	if rem < 0 { // before 1970: floor, not truncation
		n--
		rem += p
	}
	return n, per - int(rem)
}

// ParseRate parses a rate: "N/s" or "N/m" with N from 1 to 100,000 in plain
// digits, or "off" (which ends an inherited rate).
func ParseRate(s string) (requests, per int, off bool, err error) {
	const form = `must be "N/s" or "N/m" (N 1 to 100000), or "off"`
	if s == "off" {
		return 0, 0, true, nil
	}
	num, unit, ok := strings.Cut(s, "/")
	if !ok || num == "" || len(num) > 6 || num[0] == '0' {
		return 0, 0, false, fmt.Errorf("%s", form)
	}
	switch unit {
	case "s":
		per = 1
	case "m":
		per = 60
	default:
		return 0, 0, false, fmt.Errorf("%s", form)
	}
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return 0, 0, false, fmt.Errorf("%s", form)
		}
		requests = requests*10 + int(num[i]-'0')
	}
	if requests < 1 || requests > MaxRateRequests {
		return 0, 0, false, fmt.Errorf("%s", form)
	}
	return requests, per, false, nil
}

// splitDirectives splits a Cache-Control value on commas outside quoted
// strings.
func splitDirectives(v string) []string {
	var out []string
	start, quoted := 0, false
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				out = append(out, v[start:i])
				start = i + 1
			}
		}
	}
	return append(out, v[start:])
}

// CacheControlPrivate is the cache rule of an answer of a password route: it
// drops the directives public and s-maxage, keeps the others in their order
// and adds "private" unless a plain private or no-store remains. An absent or
// empty value gives "private". A private with an argument (private="x") does
// not make the whole answer private, so a plain one is added.
func CacheControlPrivate(v string, present bool) string {
	if !present {
		return "private"
	}
	var keep []string
	private := false
	for _, d := range splitDirectives(v) {
		d = strings.Trim(d, " \t")
		if d == "" {
			continue
		}
		name, _, _ := strings.Cut(d, "=")
		switch l := strings.ToLower(strings.Trim(name, " \t")); {
		case l == "public" || l == "s-maxage":
			continue
		case (l == "private" || l == "no-store") && l == strings.ToLower(d):
			private = true
		}
		keep = append(keep, d)
	}
	if !private {
		keep = append(keep, "private")
	}
	return strings.Join(keep, ", ")
}

// CookieFlags adds the flags of c to one Set-Cookie line. The line is split on
// ";" (blanks are space and TAB), attribute names are compared in any case,
// the first name=value pair is never read as an attribute, and a flag the
// line already holds is kept as it is (SameSite is a default, not forced).
// Flags are appended as "; Secure", "; HttpOnly" and "; SameSite=Lax". ok is
// false for a line that cannot be read (no "=" in its first pair, a byte under
// 0x20 other than TAB, or 0x7F): that line alone is removed.
func CookieFlags(line string, c Cookies) (out string, ok bool) {
	for i := 0; i < len(line); i++ {
		if b := line[i]; b == 0x7f || b < 0x20 && b != '\t' {
			return "", false
		}
	}
	parts := strings.Split(line, ";")
	if !strings.Contains(parts[0], "=") {
		return "", false
	}
	var secure, httpOnly, sameSite bool
	for _, p := range parts[1:] {
		name, _, _ := strings.Cut(p, "=")
		switch strings.ToLower(strings.Trim(name, " \t")) {
		case "secure":
			secure = true
		case "httponly":
			httpOnly = true
		case "samesite":
			sameSite = true
		}
	}
	var b strings.Builder
	b.WriteString(line)
	if c.Secure && !secure {
		b.WriteString("; Secure")
	}
	if c.HTTPOnly && !httpOnly {
		b.WriteString("; HttpOnly")
	}
	if !sameSite {
		switch c.SameSite {
		case "lax":
			b.WriteString("; SameSite=Lax")
		case "strict":
			b.WriteString("; SameSite=Strict")
		case "none":
			b.WriteString("; SameSite=None")
		}
	}
	return b.String(), true
}

func rootPath(p string) bool { return p == "" || p == "/" }

// GuardsHost reports whether a route makes its host guarded (a path with an
// ambiguous spelling is refused with 400): it has a password, or a rate or an
// in-flight limit on a path other than "/". The route's resolved wire fields
// and its effective rule are both read; either one is enough. cookies and
// request_headers never guard.
func GuardsHost(path string, f Fields, r Rule) bool {
	if f.Auth != "" {
		return true
	}
	if b := r.BasicAuth; b != nil && !b.Off {
		return true
	}
	if rootPath(path) {
		return false
	}
	if f.Rate != nil || f.MaxRequests != nil {
		return true
	}
	if r.Rate != "" && r.Rate != "off" {
		return true
	}
	return r.MaxRequests != nil && *r.MaxRequests > 0
}

// CheckLongTimeout checks a route's timeout (the wire's whole seconds: the
// core sends 1 to 3600, and 0 for the daemon's own routes, which the daemon
// times) against its resolved fields: every value over MaxPlainTimeout is the
// long timeout and needs max_requests of 1 to 100; a value below 0 or over
// 3600 is refused.
func CheckLongTimeout(f Fields, timeoutSeconds int) []Problem {
	if timeoutSeconds < 0 || timeoutSeconds > MaxTimeoutSeconds {
		return []Problem{{Field: "timeout", Text: fmt.Sprintf("must be 0 to %d seconds", MaxTimeoutSeconds)}}
	}
	if timeoutSeconds <= MaxPlainTimeout {
		return nil
	}
	if m := f.MaxRequests; m == nil || m.Requests < 1 || m.Requests > MaxLongInFlight {
		return []Problem{{Field: "timeout", Text: fmt.Sprintf("a timeout over %d seconds needs max_requests of 1 to %d", MaxPlainTimeout, MaxLongInFlight)}}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func reqHeaderValue(v string) bool {
	if v == "" || len(v) > MaxReqHeaderValue {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func checkCookies(c *Cookies) []Problem {
	var ps []Problem
	switch c.SameSite {
	case "", "lax", "strict":
	case "none":
		if !c.Secure {
			ps = append(ps, Problem{"cookies.same_site", `"none" needs secure = true`})
		}
	default:
		ps = append(ps, Problem{"cookies.same_site", `must be "lax", "strict" or "none"`})
	}
	return ps
}

// checkReqHeaderNames checks the names of one rule's request header changes,
// as written (any case) or on the wire (canonical only).
func checkReqHeaderNames(set []string, remove []string, canonical bool) []Problem {
	var ps []Problem
	seen := map[string]bool{}
	name := func(field, n string, isSet bool) {
		l := strings.ToLower(n)
		h, ok := RequestHeaderName(n)
		switch {
		case !headerName(n):
			ps = append(ps, Problem{field, fmt.Sprintf("%q is not a header name", clip(n))})
		case ClosedRequestHeader(n):
			ps = append(ps, Problem{field, fmt.Sprintf("%s cannot be changed by a rule", l)})
		case !ok:
			ps = append(ps, Problem{field, fmt.Sprintf("%s is not on the list of request headers a rule may change", l)})
		case canonical && h.Name != n:
			ps = append(ps, Problem{field, fmt.Sprintf("%s is not in canonical form (%s)", l, h.Name)})
		case isSet && h.Mode == RemoveOnly:
			ps = append(ps, Problem{field, fmt.Sprintf("%s can only be removed, not set", l)})
		case seen[l]:
			ps = append(ps, Problem{field, fmt.Sprintf("%s is named twice in one rule", l)})
		}
		seen[l] = true
	}
	for _, n := range set {
		name("request_headers.set", n, true)
	}
	for _, n := range remove {
		name("request_headers.remove", n, false)
	}
	return ps
}

func checkReqHeaders(h *ReqHeaders) []Problem {
	set := sortedKeys(h.Set)
	ps := checkReqHeaderNames(set, h.Remove, false)
	for _, n := range set {
		if !reqHeaderValue(h.Set[n]) {
			ps = append(ps, Problem{"request_headers.set", "the value of " + clip(n) + " must be 1 to 1024 printable ASCII characters"})
		}
	}
	return ps
}

func checkWireReqHeaders(h *WireReqHeaders) []Problem {
	names := make([]string, len(h.Set))
	for i, kv := range h.Set {
		names[i] = kv[0]
	}
	ps := checkReqHeaderNames(names, h.Remove, true)
	for _, kv := range h.Set {
		if !reqHeaderValue(kv[1]) {
			ps = append(ps, Problem{"request_headers.set", "the value of " + clip(kv[0]) + " must be 1 to 1024 printable ASCII characters"})
		}
	}
	return ps
}

// checkRound15f2 checks the keys of a rule that round 15f-2 added.
func (r Rule) checkRound15f2() []Problem {
	var ps []Problem
	if r.BasicAuth != nil {
		ps = append(ps, checkBasicAuth(r.BasicAuth)...)
	}
	if r.Rate != "" {
		if _, _, _, err := ParseRate(r.Rate); err != nil {
			ps = append(ps, Problem{"rate", err.Error()})
		}
	}
	if m := r.MaxRequests; m != nil && (*m < 0 || *m > MaxInFlight) {
		ps = append(ps, Problem{"max_requests", fmt.Sprintf("must be 0 to %d", MaxInFlight)})
	}
	if r.Cookies != nil {
		ps = append(ps, checkCookies(r.Cookies)...)
	}
	if r.RequestHeaders != nil {
		ps = append(ps, checkReqHeaders(r.RequestHeaders)...)
	}
	return ps
}

// checkFields2 checks the wire forms that round 15f-2 added.
func checkFields2(f Fields) []Problem {
	var ps []Problem
	add := func(field, text string) { ps = append(ps, Problem{Field: field, Text: text}) }
	if f.Auth != "" && !idOf("a-", f.Auth) {
		add("auth", `must be "a-" and 16 lower-case hex digits`)
	}
	if r := f.Rate; r != nil {
		if !idOf("r-", r.ID) {
			add("rate", `id must be "r-" and 16 lower-case hex digits`)
		}
		if r.Requests < 1 || r.Requests > MaxRateRequests || r.PerSeconds != 1 && r.PerSeconds != 60 {
			add("rate", "must be 1 to 100000 requests per 1 or 60 seconds")
		}
	}
	if m := f.MaxRequests; m != nil {
		if !idOf("r-", m.ID) {
			add("max_requests", `id must be "r-" and 16 lower-case hex digits`)
		}
		if m.Requests < 1 || m.Requests > MaxInFlight {
			add("max_requests", fmt.Sprintf("must be 1 to %d", MaxInFlight))
		}
	}
	if f.Cookies != nil {
		ps = append(ps, checkCookies(f.Cookies)...)
	}
	if f.RequestHeaders != nil {
		ps = append(ps, checkWireReqHeaders(f.RequestHeaders)...)
	}
	return ps
}
