package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

// state is what the dictionaries of the running nginx hold: zone -> key -> value.
type state map[string]map[string]string

func newState() state {
	return state{"routes": {}, "hosts": {}, "certs": {}}
}

type hostRec struct {
	T int    `json:"t"`
	R bool   `json:"r,omitempty"`
	H bool   `json:"h,omitempty"`
	C string `json:"c,omitempty"`
	G bool   `json:"g,omitempty"` // guarded: an ambiguous path spelling is a 400
	X bool   `json:"x,omitempty"` // the host has an exact route: only then is the exact key read
	// D is the most segments of any route the host can serve, its own and the
	// ones of every host: the walk of a request starts there. Always written (0
	// is a host with the root only); a record without it is walked in full.
	D int `json:"d"`
}

// segments is the number of segments of a route's path: normPath leaves no
// trailing slash, so "" (the root) has none and "/a/b" has two.
func segments(path string) int { return strings.Count(normPath(path), "/") }

type routeRec struct {
	ID string   `json:"id"`
	B  []string `json:"b,omitempty"`
	D  string   `json:"d,omitempty"`
	M  int64    `json:"m,omitempty"`
	T  int      `json:"t,omitempty"`
	PO bool     `json:"po,omitempty"`
	AP bool     `json:"ap,omitempty"`
	SH string   `json:"sh,omitempty"`
	// The fields of a rule (protocol 0.3), present only on a route that has them.
	W  string  `json:"w,omitempty"`  // rewrite: "/" strips; "" none
	AN *ansRec `json:"an,omitempty"` // the route's own answer
	RH *hdrRec `json:"rh,omitempty"` // response header changes
	ND int     `json:"nd,omitempty"` // bit i: the rule named the i-th default header of route.js
	AL [][]int `json:"al,omitempty"` // allow ranges: address bytes then the bit length
	DN [][]int `json:"dn,omitempty"`
}

type ansRec struct {
	S int    `json:"s"`
	L string `json:"l,omitempty"`
	K bool   `json:"k,omitempty"`
}

type hdrRec struct {
	Set [][2]string `json:"set,omitempty"`
	Add [][2]string `json:"add,omitempty"`
	Rm  []string    `json:"rm,omitempty"`
}

// defaultHeaders are the headers the configuration's maps fill, in the order
// of the bits of routeRec.ND (route.js has the same list).
var defaultHeaders = []string{"x-content-type-options", "x-frame-options", "referrer-policy", "cross-origin-opener-policy", "permissions-policy"}

// maxRecordBytes bounds one route record: a rule is at most 8 KiB on the
// wire, and a record is a little larger.
const maxRecordBytes = 32 << 10

func rangeRecs(list []string) ([][]int, error) {
	var out [][]int
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		a := p.Addr().AsSlice()
		rg := make([]int, 0, len(a)+1)
		for _, b := range a {
			rg = append(rg, int(b))
		}
		out = append(out, append(rg, p.Bits()))
	}
	return out, nil
}

// ruleFields puts the rule fields of a route (already checked by
// adapter.SplitRules) into its record. An error means nginx cannot hold this
// route's rule: the caller installs the route closed.
func ruleFields(rt sdk.ProxyRoute, rec *routeRec) error {
	rec.W = rt.Rewrite
	if a := rt.Answer; a != nil {
		rec.AN = &ansRec{S: a.Status, L: a.Location, K: a.KeepPath}
	}
	if h := rt.ResponseHeaders; h != nil {
		rec.RH = &hdrRec{Set: h.Set, Add: h.Add, Rm: h.Remove}
	}
	// The default headers the rule named: the core's no_default_headers and, as
	// the plugin does not trust the core to have listed them all, every name the
	// rule sets, adds or removes (a default sent beside the rule's own value
	// would be a second line of the same header).
	named := slices.Clone(rt.NoDefaultHeaders)
	if h := rt.ResponseHeaders; h != nil {
		for _, l := range [][][2]string{h.Set, h.Add} {
			for _, p := range l {
				named = append(named, p[0])
			}
		}
		named = append(named, h.Remove...)
	}
	for _, n := range named {
		if i := slices.Index(defaultHeaders, strings.ToLower(n)); i >= 0 {
			rec.ND |= 1 << i
		}
	}
	var err error
	if rec.AL, err = rangeRecs(rt.Allow); err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	if rec.DN, err = rangeRecs(rt.Deny); err != nil {
		return fmt.Errorf("deny: %w", err)
	}
	return nil
}

func normPath(p string) string {
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	return p
}

func checkName(h string) error {
	if strings.ContainsAny(h, " \t\r\n\x00") {
		return fmt.Errorf("host %q has a blank", h)
	}
	return nil
}

// exactKey is the key of an exact route: host, a blank and "=" before the path.
func exactKey(host, path string) string { return host + " =" + normPath(path) }

// wanted turns a table into dictionary entries (without certificates, which
// are fetched by ID) and the certificate IDs the table needs. The routes it
// had to install closed, because their rule does not fit nginx, are returned
// as refused (the table's rule fields were checked by adapter.SplitRules).
func wanted(t sdk.ProxyTable) (state, []string, []sdk.ProxyRefusedRoute, error) {
	w := newState()
	var ids []string
	var refused []sdk.ProxyRefusedRoute
	if _, err := netip.ParseAddrPort(t.DaemonBackend); err != nil {
		return nil, nil, nil, fmt.Errorf("daemon_backend: %w", err)
	}
	w["hosts"][" daemon"] = t.DaemonBackend
	w["hosts"][" attempts"] = fmt.Sprint(t.Limits.DialAttempts)
	seen := map[string]bool{}
	hasExact := map[string]bool{}
	depth := map[string]int{} // by host key; "" is the routes of every host
	for _, rt := range t.Routes {
		h := strings.ToLower(rt.Host)
		if rt.Exact {
			hasExact[h] = true
		}
		depth[h] = max(depth[h], segments(rt.Path))
	}
	for _, h := range t.Hosts {
		k := strings.ToLower(h.Host)
		if err := checkName(k); err != nil || k == "" {
			return nil, nil, nil, fmt.Errorf("host %q is not valid", h.Host)
		}
		r := hostRec{R: h.RedirectHTTPS, H: h.HSTS, G: h.Guarded, X: hasExact[k], D: max(depth[k], depth[""])}
		if h.TLS == "on" {
			if h.Certificate == "" {
				return nil, nil, nil, fmt.Errorf("host %s: tls on without a certificate", k)
			}
			r.T, r.C = 1, h.Certificate
			if !seen[h.Certificate] {
				seen[h.Certificate] = true
				ids = append(ids, h.Certificate)
			}
		}
		b, _ := json.Marshal(r)
		w["hosts"][k] = string(b)
	}
	for _, rt := range t.Routes {
		k := strings.ToLower(rt.Host)
		if err := checkName(k); err != nil {
			return nil, nil, nil, err
		}
		if rt.ToDaemon != "" && len(rt.Backends) > 0 {
			return nil, nil, nil, fmt.Errorf("route %s has backends and to_daemon", rt.ID)
		}
		rec := routeRec{ID: rt.ID, D: rt.ToDaemon, M: rt.MaxBodyBytes, T: rt.ResponseTimeoutSeconds,
			PO: rt.PlainOnly, AP: rt.AllowPlainHTTP, SH: rt.SecurityHeaders}
		for _, b := range rt.Backends {
			if _, err := netip.ParseAddrPort(b.Addr); err != nil {
				return nil, nil, nil, fmt.Errorf("route %s: backend: %w", rt.ID, err)
			}
			rec.B = append(rec.B, b.Addr)
		}
		b, err := recordOf(rt, &rec)
		if err != nil {
			// nginx cannot hold this route's rule: the route stays in the table,
			// closed (no backend, no rule), and is named in the answer.
			field := "rule"
			if !adapter.HasRuleFields(rt) {
				field = "backends" // only the record's size can fail here
			}
			refused = append(refused, sdk.ProxyRefusedRoute{ID: rt.ID, Field: field, Reason: "nginx cannot hold the route: " + err.Error()})
			b, _ = json.Marshal(routeRec{ID: rt.ID, M: rt.MaxBodyBytes, T: rt.ResponseTimeoutSeconds,
				PO: rt.PlainOnly, AP: rt.AllowPlainHTTP, SH: rt.SecurityHeaders})
		}
		key := k + " " + normPath(rt.Path)
		if rt.Exact {
			key = exactKey(k, rt.Path)
		}
		w["routes"][key] = string(b)
	}
	return w, ids, refused, nil
}

// recordOf is the route's record as JSON; the rule fields are added only when
// the route has any.
func recordOf(rt sdk.ProxyRoute, rec *routeRec) ([]byte, error) {
	if adapter.HasRuleFields(rt) {
		if err := ruleFields(rt, rec); err != nil {
			return nil, err
		}
	}
	b, _ := json.Marshal(rec)
	if len(b) > maxRecordBytes {
		return nil, fmt.Errorf("the route's record is %d bytes; at most %d", len(b), maxRecordBytes)
	}
	return b, nil
}

func countBackends(t sdk.ProxyTable) int {
	n := 0
	for _, r := range t.Routes {
		n += len(r.Backends)
	}
	return n
}

// loadedRuleRoutes is the answer's rule_routes: the routes of the split that
// carry rule fields, minus the ones nginx could not hold (held: routes that
// the shared check accepted and recordOf closed). A held route that had no
// rule field was never counted, so it is not taken off, and a route the shared
// check closed (its Exact flag stays, but it was not counted) is skipped.
func loadedRuleRoutes(split adapter.RuleSplit, held []sdk.ProxyRefusedRoute) int {
	skip := make(map[string]bool, len(split.Refused)+len(held))
	for _, r := range split.Refused {
		skip[r.ID] = true
	}
	for _, r := range held {
		skip[r.ID] = true
	}
	n := 0
	for _, r := range split.Table.Routes {
		if !skip[r.ID] && adapter.HasRuleFields(r) {
			n++
		}
	}
	return n
}
