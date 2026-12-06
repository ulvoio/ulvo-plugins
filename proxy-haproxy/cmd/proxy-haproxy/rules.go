package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The rule fields of protocol 0.3 (per-path rules of the proxy) live in map
// files keyed by the route's ID, never in haproxy.cfg: a rule change is a map
// commit over the runtime socket and needs no reload. Every text of a rule
// that enters a map line (and so a runtime command) is percent-encoded byte by
// byte by pct (rule F14): the line then holds letters, digits, '%' and the
// delimiters ';' ',' '=' '/' of the record format only, never a blank, a quote,
// a newline or a '#'. The configuration decodes with url_dec, the Lua script
// (ulvoLua) with its own unpct.
//
// Records, by map (the map names are in conf.go):
//
//	rw    PLEN;REWRITE        the length of the route's path; the rewrite without a trailing slash ("/" is empty)
//	ans   STATUS;KEEP;PLEN;PHRASE;LOCATION;ORIGIN;PATH
//	hdr   ,ND,ND,;ITEMS       the default headers the rule names (plain, lower case); items "s|a|rNAME[=VALUE]" joined by ","
//	addr  ALLOWSET;ALLOW;DENY ranges "HEXADDR/BITS" joined by ","; the address is 8 (IPv4) or 32 (IPv6) hex digits

// features is what the hello declares; ulvo-plugin.toml's [proxy] features
// lists the same names (a test compares them). Round 15f-2: the trials H5 to H8
// (docs/design/stage-15-trial/trial15f2-hap.md) all passed, so all six are
// declared.
var features = []string{sdk.FeatureExact, sdk.FeatureRewrite, sdk.FeatureAnswer, sdk.FeatureResponseHeaders, sdk.FeatureAddress, sdk.FeatureGuard,
	sdk.FeaturePassword, sdk.FeatureRate, sdk.FeatureMaxRequests, sdk.FeatureCookies, sdk.FeatureRequestHeaders, sdk.FeatureLongTimeout, sdk.FeatureWeights, sdk.FeatureEdge, sdk.FeatureLock, sdk.FeatureConsole, sdk.FeatureWake}

// pct percent-encodes every byte but letters and digits.
func pct(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

var (
	safeHeaderName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	safeLowerName  = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// rules is what a route holds of protocol 0.3, already encoded for the maps.
type rules struct {
	Exact bool
	RW    string // the record of map rw, "" for none
	Ans   string
	Hdr   string
	Addr  string
	// Round 15f-2 (limits.go)
	Auth string // the auth id: map ra
	Rate string // map rate
	Busy string // map busy
	RQ   string // map rq
	CK   string // map ck
}

// maxRecordBytes is the longest map line the adapter writes. A runtime
// `add map` line cannot be longer than HAProxy's buffer, which is the header
// limit plus tune.maxrewrite (see conf.go: tune.bufsize); 512 bytes stay for
// the command, the key and the ID.
func maxRecordBytes(l sdk.ProxyLimits) int { return l.HeaderBytes + 1024 - 512 }

// buildRules encodes the rule fields of a route that SplitRules accepted. It
// re-checks every value that reaches a line, so that a value that is not what
// pathrule promised is refused here and never written. The error names the
// field; the route is then installed closed.
func buildRules(rt sdk.ProxyRoute, p string, l sdk.ProxyLimits) (rules, string, error) {
	var out rules
	out.Exact = rt.Exact
	plen := 0
	if p != "/" {
		plen = len(p)
	}
	if rt.Rewrite != "" {
		if err := checkRewrite(rt.Rewrite); err != nil {
			return out, "rewrite", err
		}
		out.RW = fmt.Sprintf("%d;%s", plen, pct(strings.TrimSuffix(rt.Rewrite, "/")))
	}
	if a := rt.Answer; a != nil {
		if a.Status < 100 || a.Status > 599 {
			return out, "answer", fmt.Errorf("status %d is not a status", a.Status)
		}
		keep := 0
		if a.KeepPath {
			keep = 1
		}
		var origin, path string
		if a.Location != "" {
			if strings.ContainsAny(a.Location, "\r\n\x00 \\") || len(a.Location) > pathrule.MaxRedirectBytes {
				return out, "answer.location", fmt.Errorf("the location is not a plain target")
			}
			origin, path = splitOrigin(a.Location)
		}
		out.Ans = fmt.Sprintf("%d;%d;%d;%s;%s;%s;%s", a.Status, keep, plen, pct(http.StatusText(a.Status)), pct(a.Location), pct(origin), pct(path))
	}
	if h := rt.ResponseHeaders; h != nil || len(rt.NoDefaultHeaders) > 0 {
		rec, err := headerRecord(h, rt.NoDefaultHeaders)
		if err != nil {
			return out, "response_headers", err
		}
		out.Hdr = rec
	}
	if rt.AllowSet || len(rt.Allow) > 0 || len(rt.Deny) > 0 {
		// An empty allow and no deny is everyone: no record, no work.
		if len(rt.Allow) > 0 || len(rt.Deny) > 0 {
			rec, field, err := addrRecord(rt)
			if err != nil {
				return out, field, err
			}
			out.Addr = rec
		}
	}
	if field, err := buildLimits(rt, &out); err != nil {
		return out, field, err
	}
	for _, rec := range []string{out.RW, out.Ans, out.Hdr, out.Addr, out.RQ, out.CK, out.Rate, out.Busy} {
		if len(rec) > maxRecordBytes(l) {
			return out, "rule", fmt.Errorf("the rule is %d bytes encoded; this proxy holds at most %d (header_bytes)", len(rec), maxRecordBytes(l))
		}
	}
	return out, "", nil
}

func checkRewrite(s string) error {
	if s == "/" {
		return nil
	}
	if _, err := pathrule.CheckPath(s); err != nil {
		return err
	}
	return nil
}

// splitOrigin cuts "https://host:8080/path" into "https://host:8080" and
// "/path"; a target that begins with "/" has no origin (pathrule's rule).
func splitOrigin(to string) (origin, path string) {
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

// headerRecord encodes the header changes. A name is held to its pattern a
// second time, a value to the bytes 0x20 to 0x7E.
func headerRecord(h *sdk.ProxyHeaders, nodefault []string) (string, error) {
	var nd strings.Builder
	nd.WriteByte(',')
	for _, n := range nodefault {
		if !safeLowerName.MatchString(n) {
			return "", fmt.Errorf("%q is not a header name", clipText(n))
		}
		nd.WriteString(n + ",")
	}
	var items []string
	if h != nil {
		item := func(kind string, name, value string, withValue bool) error {
			if !safeHeaderName.MatchString(name) {
				return fmt.Errorf("%q is not a header name", clipText(name))
			}
			if !withValue {
				items = append(items, kind+pct(name))
				return nil
			}
			for i := 0; i < len(value); i++ {
				if value[i] < 0x20 || value[i] > 0x7e {
					return fmt.Errorf("the value of %s has a byte outside 0x20 to 0x7E", name)
				}
			}
			items = append(items, kind+pct(name)+"="+pct(value))
			return nil
		}
		for _, kv := range h.Set {
			if err := item("s", kv[0], kv[1], true); err != nil {
				return "", err
			}
		}
		for _, kv := range h.Add {
			if err := item("a", kv[0], kv[1], true); err != nil {
				return "", err
			}
		}
		for _, n := range h.Remove {
			if err := item("r", n, "", false); err != nil {
				return "", err
			}
		}
	}
	return nd.String() + ";" + strings.Join(items, ","), nil
}

func clipText(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// addrRecord turns the ranges into hex bytes and a bit length (the peer is
// compared as `src,hex` is written by HAProxy: 4 or 16 bytes).
func addrRecord(rt sdk.ProxyRoute) (string, string, error) {
	enc := func(field string, list []string) (string, error) {
		parts := make([]string, 0, len(list))
		for _, s := range list {
			pf, err := pathrule.ParseRange(s)
			if err != nil {
				return "", fmt.Errorf("%s: %v", field, err)
			}
			a := pf.Addr()
			parts = append(parts, fmt.Sprintf("%X/%d", addrBytes(a), pf.Bits()))
		}
		return strings.Join(parts, ","), nil
	}
	allow, err := enc("allow", rt.Allow)
	if err != nil {
		return "", "allow", err
	}
	deny, err := enc("deny", rt.Deny)
	if err != nil {
		return "", "deny", err
	}
	set := 0
	if rt.AllowSet {
		set = 1
	}
	return strconv.Itoa(set) + ";" + allow + ";" + deny, "", nil
}

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}
