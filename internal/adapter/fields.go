package adapter

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The rules of the text fields of a request line (round 15e, S2, S4, S8, S10).
// Each is a pure function with a table test. The proxy cuts first; these cut
// again, because the core trusts neither: whatever a proxy sent, the line
// that leaves the adapter obeys them.

// cutUTF8 cuts s to at most n bytes at a character boundary.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// unsafeRune is a character that must not reach a store or a terminal: C0, DEL,
// C1, U+2028 and U+2029, and the bidi controls U+202A to 202E and U+2066 to 2069.
func unsafeRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// cleanText removes the unsafe characters and invalid UTF-8 from s and cuts it
// to n bytes.
func cleanText(s string, n int) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			clean = false
			break
		}
	}
	if clean {
		return cutUTF8(s, n)
	}
	var b strings.Builder
	b.Grow(min(len(s), n))
	for i := 0; i < len(s) && b.Len() < n; {
		r, w := utf8.DecodeRuneInString(s[i:])
		i += w
		if (r == utf8.RuneError && w <= 1) || unsafeRune(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cleanPath is the path without a query string (and without a fragment), cleaned and cut at sdk.MaxPathBytes.
func cleanPath(p string) string {
	if q := strings.IndexAny(p, "?#"); q >= 0 {
		p = p[:q]
	}
	return cleanText(p, sdk.MaxPathBytes)
}

// cleanUserAgent is the User-Agent header, cleaned and cut at sdk.MaxUserAgentBytes.
func cleanUserAgent(s string) string { return cleanText(s, sdk.MaxUserAgentBytes) }

// hostChar tells the characters a referer's host may have: letters, digits, and
// the dot, hyphen, underscore, colon (a port or IPv6), brackets and percent. Anything else
// (a space, a quote, a control, raw UTF-8) makes the referer empty.
func hostChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']' || c == '%'
}

// reduceReferer keeps "scheme://host" of a Referer and nothing else (S10): the
// scheme http or https (any case, written in lower case), the host as it
// stands, with a port. A path, a query, a fragment, user information
// (an "@" in the authority) or any other scheme gives "". The result is cut at
// sdk.MaxRefererBytes.
func reduceReferer(s string) string {
	var scheme string
	switch {
	case len(s) >= 7 && strings.EqualFold(s[:7], "http://"):
		scheme, s = "http://", s[7:]
	case len(s) >= 8 && strings.EqualFold(s[:8], "https://"):
		scheme, s = "https://", s[8:]
	default:
		return ""
	}
	end := len(s)
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '/' || c == '?' || c == '#' || c == '\\' {
			end = i
			break
		}
	}
	host := s[:end]
	if host == "" {
		return ""
	}
	for i := 0; i < len(host); i++ {
		if !hostChar(host[i]) {
			return ""
		}
	}
	if !portShape(host) {
		return ""
	}
	// A cut host would name another host: over the bound the referer is empty.
	if len(scheme)+len(host) > sdk.MaxRefererBytes {
		return ""
	}
	return scheme + host
}

// portShape tells that what follows the last colon of host (outside the
// brackets of an IPv6 literal) is a port: digits only. Text after a colon may
// be the rest of user information ("user:secret\@h" is cut at the backslash).
func portShape(host string) bool {
	rest := host
	if host[0] == '[' {
		i := strings.IndexByte(host, ']')
		if i < 0 {
			return false
		}
		if rest = host[i+1:]; rest == "" {
			return true
		}
		if rest[0] != ':' {
			return false
		}
	}
	i := strings.LastIndexByte(rest, ':')
	if i < 0 {
		return true
	}
	port := rest[i+1:]
	if port == "" {
		return false
	}
	for j := 0; j < len(port); j++ {
		if port[j] < '0' || port[j] > '9' {
			return false
		}
	}
	return true
}

// cleanRequestID returns id when it matches [0-9a-f-]{1,36}, else "": a
// request id is the proxy's own ($request_id, a uuid), never text of a
// visitor (S4).
func cleanRequestID(id string) string {
	if len(id) < 1 || len(id) > 36 {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return ""
		}
	}
	return id
}

// closedReason returns the constant of the closed list that v spells, else "".
// It does not allocate.
func closedReason(v []byte) string {
	switch string(v) {
	case sdk.ReasonNoBackend:
		return sdk.ReasonNoBackend
	case sdk.ReasonConnectRefused:
		return sdk.ReasonConnectRefused
	case sdk.ReasonConnectTimeout:
		return sdk.ReasonConnectTimeout
	case sdk.ReasonResponseTimeout:
		return sdk.ReasonResponseTimeout
	case sdk.ReasonBackendClosed:
		return sdk.ReasonBackendClosed
	case sdk.ReasonBodyTooLarge:
		return sdk.ReasonBodyTooLarge
	case sdk.ReasonBadRequest:
		return sdk.ReasonBadRequest
	case sdk.ReasonClientClosed:
		return sdk.ReasonClientClosed
	case sdk.ReasonRefused:
		return sdk.ReasonRefused
	case sdk.ReasonRule:
		return sdk.ReasonRule
	case sdk.ReasonAddress:
		return sdk.ReasonAddress
	case sdk.ReasonPassword:
		return sdk.ReasonPassword
	case sdk.ReasonPasswordWrong:
		return sdk.ReasonPasswordWrong
	case sdk.ReasonRate:
		return sdk.ReasonRate
	case sdk.ReasonBusy:
		return sdk.ReasonBusy
	case sdk.ReasonOriginLock:
		return sdk.ReasonOriginLock
	case sdk.ReasonWakeTimeout:
		return sdk.ReasonWakeTimeout
	case sdk.ReasonWakeRefused:
		return sdk.ReasonWakeRefused
	}
	return ""
}

// reasonOf is the reason of a request. A status 499 is a visitor who left
// (the rule of Reporter.add turned an abort into 499 before), except under
// HAProxy without a C flag. Else a proxy
// that words its own reason (nginx's map, key "n") is taken if it is in the
// closed list; else the proxy's hook (Reporter.SetReasonFunc: HAProxy words
// its termination state, key "f"), when there is one, is called with the
// status after the 499 rule, the flags and the backend, and its answer is
// taken if it is in the closed list. Anything else gives "": a reason is set
// only when it is certain.
func reasonOf(hook func(status int, flags, backend string) string, status int, own, term []byte, backend string) string {
	// HAProxy tells a client abort by its C flag, and a 499 of the application
	// has none. nginx has no flag (term is empty): it cannot tell the two
	// apart, so a 499 there is taken as the client's.
	if status == 499 && (len(term) == 0 || term[0] == 'C') {
		return sdk.ReasonClientClosed
	}
	if r := closedReason(own); r != "" {
		return r
	}
	if hook == nil {
		return ""
	}
	return closedReason([]byte(hook(status, string(term), backend)))
}

// absentDash turns HAProxy's lone "-" (an absent header or unset capture) into
// an absent value; nginx writes an empty string.
// haproxy is true when the line has a termination state (key "f"): under
// nginx a user agent of exactly "-" is the visitor's own text.
func absentDash(v []byte, haproxy bool) []byte {
	if haproxy && len(v) == 1 && v[0] == '-' {
		return nil
	}
	return v
}

// upstreamMS reads the backend's response time in seconds as the proxy
// wrote it: a number, a string with a number, "-" or nothing (0), or a list
// of them (nginx: "0.002, 0.010", the last one answered). It returns
// milliseconds; a time under a millisecond is 0, which the line leaves out.
func upstreamMS(v []byte) int64 {
	if j := bytes.LastIndexAny(v, ", :"); j >= 0 {
		v = v[j+1:]
	}
	return parseSeconds(v).Milliseconds()
}

// unescapeJSON decodes the inside of a JSON string (no quotes). It is lenient:
// a cut escape at the end is dropped, an unknown escape is kept as its
// character, bytes that are not UTF-8 stay as they are (nginx does not
// check them; the cleaners remove them).
func unescapeJSON(raw []byte) string {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw)
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(raw) {
			break
		}
		switch raw[i] {
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'u':
			r, n := hex4(raw[i+1:])
			if n == 0 {
				i = len(raw)
				break
			}
			i += n
			if r >= 0xd800 && r < 0xdc00 && i+6 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
				if r2, n2 := hex4(raw[i+3:]); n2 > 0 && r2 >= 0xdc00 && r2 < 0xe000 {
					r = 0x10000 + (r-0xd800)<<10 + (r2 - 0xdc00)
					i += 2 + n2
				}
			}
			out = utf8.AppendRune(out, r)
		default: // \" \\ \/ and anything else
			out = append(out, raw[i])
		}
	}
	return string(out)
}

// hex4 reads four hex digits; n is 4, or 0 when there are not four.
func hex4(b []byte) (r rune, n int) {
	if len(b) < 4 {
		return 0, 0
	}
	for i := 0; i < 4; i++ {
		c := b[i]
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			c = c - 'A' + 10
		default:
			return 0, 0
		}
		r = r<<4 | rune(c)
	}
	return r, 4
}
