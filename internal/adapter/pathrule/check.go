package pathrule

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ParseSize parses a size as the manifest writes sizes: digits, optionally
// followed by K, M or G (binary multiples, either case). A bare number is
// bytes. The result is 1 byte to 16G.
func ParseSize(s string) (int64, error) {
	const form = `must be digits, optionally followed by K, M or G, for example "32M"`
	if s == "" {
		return 0, errors.New(form)
	}
	mult := int64(1)
	digits := s
	switch s[len(s)-1] {
	case 'K', 'k':
		mult, digits = 1<<10, s[:len(s)-1]
	case 'M', 'm':
		mult, digits = 1<<20, s[:len(s)-1]
	case 'G', 'g':
		mult, digits = 1<<30, s[:len(s)-1]
	}
	if digits == "" || len(digits) > 12 {
		return 0, errors.New(form)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, errors.New(form)
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n <= 0 || n > MaxBodyBytes/mult {
		return 0, errors.New("must be at least 1 byte and at most 16G")
	}
	return n * mult, nil
}

// ClosedHeader reports whether a response header name is refused: it is on
// [ClosedResponseHeaders] or starts with "podos-" (any case).
func ClosedHeader(name string) bool {
	l := strings.ToLower(name)
	return strings.HasPrefix(l, "podos-") || slices.Contains(ClosedResponseHeaders, l)
}

// WireBytes is the length the caps count for one rule: the bytes of its JSON
// in wire form.
func WireBytes(f Fields) int {
	b, err := json.Marshal(f)
	if err != nil { // cannot happen: Fields holds strings, numbers and booleans
		return 0
	}
	return len(b)
}

// Check checks a rule's syntax and the limits of protocol 0.3. It makes no
// lookup (it does not know if a service exists) and returns every problem, not
// the first. The rule's path is checked by [CheckPath].
func (r Rule) Check() []Problem {
	var ps []Problem
	add := func(field, format string, args ...any) {
		ps = append(ps, Problem{Field: field, Text: fmt.Sprintf(format, args...)})
	}
	if b, err := json.Marshal(r); err == nil && len(b) > MaxRuleBytes {
		add("", "the rule is %d bytes; at most %d", len(b), MaxRuleBytes)
	}
	switch r.Match {
	case "", MatchPrefix, MatchExact:
	default:
		add("match", `must be "prefix" or "exact"`)
	}
	if r.Service != "" && !serviceName(r.Service) {
		add("service", "is not a service name (lower case letters, digits and hyphens)")
	}
	if r.Rewrite != "" {
		if err := checkSegments(r.Rewrite); err != nil {
			add("rewrite", "%v", err)
		}
	}
	answers := 0
	if r.Status != 0 {
		answers++
		if !statusOK(r.Status) {
			add("status", "must be 400 to 599, but not 401 or 407")
		}
	}
	if r.Redirect != nil {
		answers++
		keep := r.Redirect.KeepPath == nil || *r.Redirect.KeepPath
		ps = append(ps, checkRedirect(r.Redirect.To, r.Redirect.Status, keep)...)
	}
	if answers == 2 {
		add("redirect", "cannot be used with status: a rule answers with one of them")
	}
	if answers > 0 && r.Rewrite != "" {
		add("rewrite", "cannot be used with status or redirect: the rule answers itself")
	}
	if answers > 0 && r.Service != "" {
		add("service", "cannot be used with status or redirect: the rule answers itself")
	}
	if h := r.ResponseHeaders; h != nil {
		ps = append(ps, checkHeaders(sortedPairs(h.Set), sortedPairs(h.Add), h.Remove)...)
	}
	if r.Allow != nil {
		ps = append(ps, checkRanges("allow", *r.Allow, false)...)
	}
	if r.Deny != nil {
		ps = append(ps, checkRanges("deny", *r.Deny, false)...)
	}
	if r.MaxBody != "" {
		if _, err := ParseSize(r.MaxBody); err != nil {
			add("max_body", "%v", err)
		}
	}
	if r.Timeout != 0 && !slices.Contains(Timeouts, r.Timeout) {
		add("timeout", "must be 5, 15, 60, 300 or 3600 seconds")
	}
	ps = append(ps, r.checkRound15f2()...)
	return ps
}

// CheckFields checks the resolved form of a rule: what both proxy plugins run
// again on what they receive. Field names are the manifest's. It returns every
// problem, not the first.
func CheckFields(f Fields) []Problem {
	var ps []Problem
	add := func(field, format string, args ...any) {
		ps = append(ps, Problem{Field: field, Text: fmt.Sprintf(format, args...)})
	}
	if n := WireBytes(f); n > MaxRuleBytes {
		add("", "the rule is %d bytes in wire form; at most %d", n, MaxRuleBytes)
	}
	if f.Rewrite != "" {
		if err := checkSegments(f.Rewrite); err != nil {
			add("rewrite", "%v", err)
		}
	}
	if a := f.Answer; a != nil {
		if f.Rewrite != "" {
			add("rewrite", "cannot be used with an answer")
		}
		if a.Location == "" {
			if !statusOK(a.Status) {
				add("status", "must be 400 to 599, but not 401 or 407")
			}
			if a.KeepPath {
				add("redirect.keep_path", "is set on a refusal")
			}
		} else {
			ps = append(ps, checkRedirect(a.Location, a.Status, a.KeepPath)...)
			if a.Status == 0 {
				add("redirect.status", "must be 301, 302, 307 or 308 on the wire")
			}
		}
	}
	if h := f.ResponseHeaders; h != nil {
		ps = append(ps, checkHeaders(h.Set, h.Add, h.Remove)...)
	}
	if len(f.NoDefaultHeaders) > MaxHeaderNames {
		add("response_headers", "names more than %d headers", MaxHeaderNames)
	}
	for _, n := range f.NoDefaultHeaders {
		if !headerName(n) {
			add("response_headers", "%q is not a header name", clip(n))
		}
	}
	ps = append(ps, checkRanges("allow", f.Allow, true)...)
	ps = append(ps, checkRanges("deny", f.Deny, true)...)
	if !f.AllowSet && len(f.Allow) > 0 {
		add("allow", "has ranges but allow_set is false")
	}
	ps = append(ps, checkFields2(f)...)
	return ps
}

func serviceName(s string) bool {
	if s == "" || len(s) > 63 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func statusOK(s int) bool { return s >= 400 && s <= 599 && s != 401 && s != 407 }

// checkRanges checks one list. With canonical set the entries must already be
// in stored form (the wire's); otherwise any spelling that parses is fine (the
// stored form is made from it).
func checkRanges(field string, list []string, canonical bool) []Problem {
	var ps []Problem
	if len(list) > MaxRanges {
		ps = append(ps, Problem{field, fmt.Sprintf("has %d ranges; at most %d", len(list), MaxRanges)})
	}
	for i, s := range list {
		if i >= MaxRanges {
			break
		}
		p, err := ParseRange(s)
		switch {
		case err != nil:
			ps = append(ps, Problem{field, fmt.Sprintf("%q: %v", clip(s), err)})
		case canonical && p.String() != s:
			ps = append(ps, Problem{field, fmt.Sprintf("%q is not in stored form (%s)", clip(s), p)})
		}
	}
	return ps
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// checkRedirect checks a redirect's target, status and keep_path.
func checkRedirect(to string, status int, keepPath bool) []Problem {
	var ps []Problem
	switch status {
	case 0, 301, 302, 307, 308:
	default:
		ps = append(ps, Problem{"redirect.status", "must be 301, 302, 307 or 308"})
	}
	if err := checkTarget(to); err != nil {
		ps = append(ps, Problem{"redirect.to", err.Error()})
	} else if keepPath && strings.Contains(to, "?") {
		ps = append(ps, Problem{"redirect.keep_path", "cannot be true when to has a query; set keep_path = false"})
	}
	return ps
}

// checkTarget checks a redirect target: at most 2,048 bytes of visible ASCII,
// "/path" or http(s)://host[:port][/path][?query]; no user information, no
// fragment, no backslash, no "//" at the start of a path.
func checkTarget(to string) error {
	switch {
	case to == "":
		return errors.New("a target is required")
	case len(to) > MaxRedirectBytes:
		return fmt.Errorf("is longer than %d bytes", MaxRedirectBytes)
	}
	for i := 0; i < len(to); i++ {
		switch c := to[i]; {
		case c <= ' ' || c >= 0x7f:
			return errors.New("may only contain visible ASCII characters (no blank, control or non-ASCII byte)")
		case c == '\\':
			return errors.New(`must not contain "\"`)
		case c == '#':
			return errors.New("must not have a fragment")
		case c == '%':
			if i+2 >= len(to) {
				return errors.New("has a bad percent escape")
			}
			_, ok1 := unhex(to[i+1])
			_, ok2 := unhex(to[i+2])
			if !ok1 || !ok2 {
				return errors.New("has a bad percent escape")
			}
		}
	}
	for _, scheme := range []string{"https://", "http://"} {
		if r, ok := strings.CutPrefix(to, scheme); ok {
			authority := r
			if i := strings.IndexAny(r, "/?"); i >= 0 {
				authority = r[:i]
			}
			return checkAuthority(authority)
		}
	}
	switch {
	case strings.HasPrefix(to, "//"):
		return errors.New(`must not begin with "//"`)
	case to[0] != '/':
		return errors.New(`must be a path beginning with "/" or an http:// or https:// address`)
	}
	return nil
}

func checkAuthority(a string) error {
	if strings.Contains(a, "@") {
		return errors.New("must not hold user information")
	}
	host, port, hasPort := strings.Cut(a, ":")
	if hasPort {
		n, err := strconv.Atoi(port)
		if len(port) == 0 || len(port) > 5 || err != nil || n < 1 || n > 65535 || strings.ContainsAny(port, "+-") {
			return errors.New("has a bad port")
		}
	}
	if host == "" || len(host) > 253 {
		return errors.New("has no valid host")
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return errors.New("has no valid host")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return errors.New("has no valid host (letters, digits, hyphens and dots only)")
			}
		}
	}
	return nil
}

func headerName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func headerValue(v string) bool {
	if v == "" || len(v) > MaxHeaderValue {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func sortedPairs(m map[string]string) [][2]string {
	out := make([][2]string, 0, len(m))
	for k, v := range m {
		out = append(out, [2]string{k, v})
	}
	slices.SortFunc(out, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	return out
}

// checkHeaders checks the names and values of a rule's response header
// changes: the name pattern, the closed list, a name only once in a rule (any
// case, across set, add and remove), at most 16 names, values of 1 to 2,048
// printable bytes.
func checkHeaders(set, add [][2]string, remove []string) []Problem {
	var ps []Problem
	seen := map[string]bool{}
	names := 0
	name := func(field, n string) {
		names++
		l := strings.ToLower(n)
		switch {
		case !headerName(n):
			ps = append(ps, Problem{field, fmt.Sprintf("%q is not a header name (letters, digits and hyphens, 1 to 64)", clip(n))})
		case ClosedHeader(n):
			ps = append(ps, Problem{field, fmt.Sprintf("%s cannot be changed by a rule", l)})
		case seen[l]:
			ps = append(ps, Problem{field, fmt.Sprintf("%s is named twice in one rule", l)})
		}
		seen[l] = true
	}
	for _, kv := range set {
		name("response_headers.set", kv[0])
		if !headerValue(kv[1]) {
			ps = append(ps, Problem{"response_headers.set", "the value of " + clip(kv[0]) + " must be 1 to 2048 printable ASCII characters"})
		}
	}
	for _, kv := range add {
		name("response_headers.add", kv[0])
		if !headerValue(kv[1]) {
			ps = append(ps, Problem{"response_headers.add", "the value of " + clip(kv[0]) + " must be 1 to 2048 printable ASCII characters"})
		}
	}
	for _, n := range remove {
		name("response_headers.remove", n)
	}
	if names > MaxHeaderNames {
		ps = append(ps, Problem{"response_headers", fmt.Sprintf("names %d headers; at most %d", names, MaxHeaderNames)})
	}
	return ps
}
