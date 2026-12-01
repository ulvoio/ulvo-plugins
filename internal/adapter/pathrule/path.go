package pathrule

import (
	"errors"
	"strings"
)

const hexDigits = "0123456789ABCDEF"

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// CleanPath is the cleaned path every proxy matches on: the raw path (no
// query) must begin with "/"; every percent escape is decoded once (so "%25"
// gives a literal "%"); a bad escape or a NUL byte makes the path invalid;
// then, on the decoded bytes, empty and "." segments are dropped and ".."
// removes the segment before it (".." above the root is invalid). A trailing
// slash is kept. A raw "#" (a fragment never belongs in a request target; a
// backend may cut the target there) makes the path invalid too. An invalid
// path is answered 400 on every host.
func CleanPath(raw string) (clean string, ok bool) {
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	dec := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '#' {
			return "", false
		}
		if c == '%' {
			if i+2 >= len(raw) {
				return "", false
			}
			h, ok1 := unhex(raw[i+1])
			l, ok2 := unhex(raw[i+2])
			if !ok1 || !ok2 {
				return "", false
			}
			c = h<<4 | l
			i += 2
		}
		if c == 0 {
			return "", false
		}
		dec = append(dec, c)
	}
	segs := strings.Split(string(dec[1:]), "/")
	out := make([]string, 0, len(segs))
	trailing := false
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case "", ".":
			trailing = last
		case "..":
			if len(out) == 0 {
				return "", false
			}
			out = out[:len(out)-1]
			trailing = last
		default:
			out = append(out, s)
			trailing = false
		}
	}
	if len(out) == 0 {
		return "/", true
	}
	clean = "/" + strings.Join(out, "/")
	if trailing {
		clean += "/"
	}
	return clean, true
}

// Ambiguous reports whether the raw path has a spelling that a backend might
// read differently from the cleaned path. A guarded host answers it 400, so
// that what was matched is what is sent. It is true for: %2f, %5c, %2e, %25,
// %00 and %3b in any case, a bad percent escape, a raw backslash, ";" or "#", an
// empty segment (a trailing slash is not one), a "." or ".." segment, and a
// path that does not begin with "/".
func Ambiguous(raw string) bool {
	if raw == "" || raw[0] != '/' {
		return true
	}
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\', ';', '#', 0:
			return true
		case '%':
			if i+2 >= len(raw) {
				return true
			}
			h, ok1 := unhex(raw[i+1])
			l, ok2 := unhex(raw[i+2])
			if !ok1 || !ok2 {
				return true
			}
			switch h<<4 | l {
			case '/', '\\', '.', '%', 0, ';':
				return true
			}
			i += 2
		}
	}
	segs := strings.Split(raw[1:], "/")
	for i, s := range segs {
		switch {
		case s == "." || s == "..":
			return true
		case s == "" && i != len(segs)-1:
			return true
		}
	}
	return false
}

// Key is the lookup key of a cleaned path: it has no trailing slash, and the
// root is "".
func Key(clean string) string {
	return strings.TrimSuffix(clean, "/")
}

// Covers reports whether a route covers a lookup key. The route's path is ""
// (the root) or "/prefix" without a trailing slash. An exact route covers its
// own path only (the key has no trailing slash, so "/admin" and "/admin/"
// both give the key "/admin"); any other route covers its path and everything
// below it on a segment border. Case matters.
func Covers(routePath string, exact bool, key string) bool {
	if exact {
		return key == routePath
	}
	return routePath == "" || key == routePath || (strings.HasPrefix(key, routePath) && key[len(routePath)] == '/')
}

// EncodePath percent-encodes a cleaned path: every byte outside A-Z a-z 0-9
// - . _ ~ and "/" becomes %XX (upper case). The result never holds CR, LF, a
// blank or a backslash, never begins with "//" or "/\", and is "/" when
// empty.
func EncodePath(clean string) string {
	var b strings.Builder
	b.Grow(len(clean) + 8)
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~', c == '/':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	s := b.String()
	if s == "" || s[0] != '/' {
		s = "/" + s
	}
	for strings.HasPrefix(s, "//") {
		s = s[1:]
	}
	return s
}

// Upstream is the request URI sent to the backend of a rewritten route: the
// rewrite (without a trailing slash; "/" strips the route's path) plus the
// rest of the cleaned path behind the route's path, encoded by [EncodePath],
// and "?" with the raw query when there is one. With an empty rewrite the
// cleaned path itself is encoded (a proxy that sends the raw URI does not
// call this).
func Upstream(routePath, rewrite, clean, rawQuery string) string {
	rest := strings.TrimPrefix(clean, routePath)
	base := ""
	if rewrite == "" {
		base = routePath
	} else {
		base = strings.TrimSuffix(rewrite, "/")
	}
	out := EncodePath(base + rest)
	if rawQuery != "" {
		out += "?" + rawQuery
	}
	return out
}

// Location is the Location header of a redirect answer. Without KeepPath it
// is the target as written. With it, the rest of the cleaned path behind the
// route's path is joined to the target's path by [EncodePath] and the raw
// query is appended (the target has no query then; the check refuses it).
func Location(a Answer, routePath, clean, rawQuery string) string {
	if !a.KeepPath {
		return a.Location
	}
	origin, p := splitTarget(a.Location)
	rest := strings.TrimPrefix(clean, routePath)
	out := origin + p
	if rest != "" {
		out = origin + strings.TrimSuffix(p, "/") + EncodePath(rest)
	}
	if rawQuery != "" {
		out += "?" + rawQuery
	}
	return out
}

// splitTarget splits "https://host:8080/path" into "https://host:8080" and
// "/path"; a target that starts with "/" has no origin. A query is part of
// neither (the caller has refused it with keep_path).
func splitTarget(to string) (origin, path string) {
	for _, scheme := range []string{"https://", "http://"} {
		if rest, ok := strings.CutPrefix(to, scheme); ok {
			i := strings.IndexAny(rest, "/?")
			if i < 0 {
				return to, ""
			}
			return scheme + rest[:i], rest[i:]
		}
	}
	return "", to
}

// HostKey is the key of a Host header (or an SNI name): lower case, the port
// and one trailing dot removed. ok is false for an empty host, an IP literal
// in brackets, a byte outside letters, digits, "-", "_" and ".", an empty
// label, a label over 63 bytes or a name over 253 bytes; the caller answers
// such a request as an unknown host.
func HostKey(hostHeader string) (host string, ok bool) {
	h := hostHeader
	if strings.HasPrefix(h, "[") {
		return "", false
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		port := h[i+1:]
		n := 0
		if len(port) > 5 {
			return "", false
		}
		for j := 0; j < len(port); j++ {
			if port[j] < '0' || port[j] > '9' {
				return "", false
			}
			n = n*10 + int(port[j]-'0')
		}
		if n > 65535 {
			return "", false
		}
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	b := []byte(h)
	label := 0 // length of the label being read
	for i, c := range b {
		switch {
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			continue
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return "", false
		}
		label++
		if label > 63 {
			return "", false
		}
	}
	if label == 0 {
		return "", false
	}
	return string(b), true
}

// CheckPath checks the path of a rule (the table key of the manifest, a
// domain entry's path) and returns it in the ingress form: "" for the root.
// A path is "/" or segments of letters, digits and - . _ ~ with a leading
// slash and no trailing one, at most 1,024 bytes, and not under the
// reserved prefixes "/.podos-" and "/.well-known/acme-challenge".
func CheckPath(p string) (norm string, err error) {
	if p == "/" {
		return "", nil
	}
	if err := checkSegments(p); err != nil {
		return "", err
	}
	if err := ReservedPath(p); err != nil {
		return "", err
	}
	return p, nil
}

// ReservedPath refuses a path under the reserved prefixes "/.podos-" and
// "/.well-known/acme-challenge". It holds for a rule's path, for the path of a
// domain entry and for the two joined (F8).
func ReservedPath(p string) error {
	p = Fold(p) // a path that equals a reserved one when case is ignored is refused too
	if strings.HasPrefix(p, ReservedPrefix) {
		return errors.New(`a path under "/.podos-" is reserved for Podos`)
	}
	if p == ACMEPrefix || strings.HasPrefix(p, ACMEPrefix+"/") {
		return errors.New(`a path under "/.well-known/acme-challenge" is reserved for certificates`)
	}
	return nil
}

// checkSegments is the form of a path without the reserved prefixes (a
// rewrite may name one: it is the backend's path).
func checkSegments(p string) error {
	switch {
	case p == "":
		return errors.New("a path is required")
	case len(p) > MaxPathBytes:
		return errors.New("path is longer than 1024 bytes")
	case p[0] != '/':
		return errors.New(`path must begin with "/"`)
	case p == "/":
		return nil
	case strings.HasSuffix(p, "/"):
		return errors.New(`path must not end with "/"`)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New(`path must not contain empty, "." or ".." segments`)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
				return errors.New("path may only contain letters, digits and - . _ ~")
			}
		}
	}
	return nil
}
