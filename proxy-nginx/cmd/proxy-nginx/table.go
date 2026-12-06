package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// state is what the dictionaries of the running nginx hold: zone -> key -> value.
type state map[string]map[string]string

func newState() state {
	return state{"routes": {}, "hosts": {}, "certs": {}, "auth": {}}
}

// authRecords turns the table's auth list into dictionary entries: id -> the
// record's text. A record that fails the shared check is left out (the routes
// that name it are refused, and an old copy in the zone is deleted); two
// records of one id refuse the whole table. The problems are never shown with a
// key or a hash: CheckAuth's texts hold none.
// validAuth is the check of the protocol (CheckAuth) on a wire record.
func validAuth(a sdk.ProxyAuthRecord) bool {
	rec := pathrule.AuthRecord{ID: a.ID, Realm: a.Realm, Key: a.Key}
	for _, u := range a.Users {
		rec.Users = append(rec.Users, pathrule.AuthUser{Name: u.Name, Hash: u.Hash})
	}
	return len(pathrule.CheckAuth(rec)) == 0
}

func authRecords(list []sdk.ProxyAuthRecord) (map[string]string, error) {
	out := map[string]string{}
	seen := map[string]bool{}
	for _, a := range list {
		if seen[a.ID] {
			return nil, errors.New("two auth records have one id")
		}
		seen[a.ID] = true
		if !validAuth(a) {
			continue
		}
		r := authRec{R: a.Realm, K: a.Key, U: [][2]string{}}
		for _, u := range a.Users {
			r.U = append(r.U, [2]string{u.Name, u.Hash})
		}
		b, _ := json.Marshal(r)
		out[a.ID] = string(b)
	}
	return out, nil
}

type hostRec struct {
	T int    `json:"t"`
	R bool   `json:"r,omitempty"`
	H bool   `json:"h,omitempty"`
	C string `json:"c,omitempty"`
	G bool   `json:"g,omitempty"` // guarded: an ambiguous path spelling is a 400
	X bool   `json:"x,omitempty"` // the host has an exact route: only then is the exact key read
	// GD: some route of the host (or of every host) carries guards, so the list
	// under the routes key "<host> !" is read (round 15f-3). A host without it
	// does no case check at all.
	GD bool `json:"gd,omitempty"`
	// D is the most segments of any route the host can serve, its own and the
	// ones of every host: the walk of a request starts there. Always written (0
	// is a host with the root only); a record without it is walked in full.
	D int `json:"d"`
	// HBA: some route of the host has a password, so a Basic Authorization is
	// removed toward the application on every route of the host (preemptive
	// credentials of browsers).
	HBA bool `json:"hba,omitempty"`
	// E: an edge host (it has an edge_peer): route.js does not let a route's
	// allow-plain-http serve it on port 80.
	E bool `json:"e,omitempty"`
	// P: a host marked proxied (13.15): "l" lock, "o" open. route.js judges the
	// socket's peer against the list under the key " sources".
	P string `json:"p,omitempty"`
}

// segments is the number of segments of a route's path: normPath leaves no
// trailing slash, so "" (the root) has none and "/a/b" has two.
func segments(path string) int { return strings.Count(normPath(path), "/") }

type routeRec struct {
	ID string   `json:"id"`
	B  []string `json:"b,omitempty"`
	// BW are the weights of B, in the same order, only when they are not all
	// equal ("w" is the rewrite): route.js without it picks round robin.
	BW []int  `json:"bw,omitempty"`
	D  string `json:"d,omitempty"`
	M  int64  `json:"m,omitempty"`
	T  int    `json:"t,omitempty"`
	PO bool   `json:"po,omitempty"`
	AP bool   `json:"ap,omitempty"`
	SH string `json:"sh,omitempty"`
	// WK (round 11a): no backend and the route may be woken; route.js sends the
	// request to a wake tier location, which parks it in the wake hub.
	WK bool `json:"wk,omitempty"`
	// The fields of a rule (protocol 0.3), present only on a route that has them.
	W  string  `json:"w,omitempty"`  // rewrite: "/" strips; "" none
	AN *ansRec `json:"an,omitempty"` // the route's own answer
	RH *hdrRec `json:"rh,omitempty"` // response header changes
	ND int     `json:"nd,omitempty"` // bit i: the rule named the i-th default header of route.js
	AL [][]int `json:"al,omitempty"` // allow ranges: address bytes then the bit length
	DN [][]int `json:"dn,omitempty"`
	// Round 15f-2 (route.js reads them by these names).
	A  string      `json:"a,omitempty"`  // the auth record's id: the route asks a password (and gets the cache rule)
	Q  *rateRec    `json:"q,omitempty"`  // rate
	MX *flightRec  `json:"mx,omitempty"` // requests in flight
	CK *cookieRec  `json:"ck,omitempty"` // cookie flags
	RQ *reqHdrsRec `json:"rq,omitempty"` // request headers, by slot
}

type rateRec struct {
	I string `json:"i"` // the origin route's id
	N int    `json:"n"`
	S int    `json:"s"` // 1 or 60 seconds
}

type flightRec struct {
	I string `json:"i"`
	N int    `json:"n"`
}

type cookieRec struct {
	S  bool   `json:"s,omitempty"`
	H  bool   `json:"h,omitempty"`
	SS string `json:"ss,omitempty"`
}

// reqHdrsRec holds the slots (indexes of pathrule.RequestHeaderNames) of the
// request headers a rule sets, with their values, and removes.
type reqHdrsRec struct {
	S []slotValue `json:"s,omitempty"`
	R []int       `json:"r,omitempty"`
}

// slotValue is written as [slot, "value"].
type slotValue struct {
	Slot  int
	Value string
}

func (s slotValue) MarshalJSON() ([]byte, error) { return json.Marshal([]any{s.Slot, s.Value}) }

// authRec is an auth record in the auth dictionary: the realm, the key and the
// users as [name, hash]. Its text is a secret: it is never logged.
type authRec struct {
	R string      `json:"r"`
	K string      `json:"k"`
	U [][2]string `json:"u"`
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
func ruleFields(rt sdk.ProxyRoute, rec *routeRec, auths map[string]bool) error {
	rec.W = rt.Rewrite
	if rt.Auth != "" {
		if !auths[rt.Auth] {
			return errors.New("the password record is missing or not valid")
		}
		rec.A = rt.Auth
		rec.AP = false // a password never answers on port 80 of a TLS host: the redirect is forced
	}
	if x := rt.Rate; x != nil {
		rec.Q = &rateRec{I: x.ID, N: x.Requests, S: x.PerSeconds}
	}
	if x := rt.MaxRequests; x != nil {
		rec.MX = &flightRec{I: x.ID, N: x.Requests}
	}
	if x := rt.Cookies; x != nil && (x.Secure || x.HTTPOnly || x.SameSite != "") {
		rec.CK = &cookieRec{S: x.Secure, H: x.HTTPOnly, SS: x.SameSite}
	}
	if x := rt.RequestHeaders; x != nil {
		rq := &reqHdrsRec{}
		for _, p := range x.Set {
			i := slotOf(p[0])
			if i < 0 {
				return errors.New("a request header name is not on the list")
			}
			rq.S = append(rq.S, slotValue{i, p[1]})
		}
		for _, n := range x.Remove {
			i := slotOf(n)
			if i < 0 {
				return errors.New("a request header name is not on the list")
			}
			rq.R = append(rq.R, i)
		}
		if len(rq.S) > 0 || len(rq.R) > 0 {
			rec.RQ = rq
		}
	}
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

// guardRec is one guarding route for the case check of route.js, as JSON text:
// [written path, folded path ("" when folding changes nothing), 1 for an exact
// route]. The fold is done here, once, at load. Every byte above 0x7E is written
// as a \u00XX escape, because njs reads a request's path as one character per
// byte and JSON.parse must give the same characters.
func guardRec(rt sdk.ProxyRoute) string {
	p := normPath(rt.Path)
	f := pathrule.Fold(p)
	if f == p {
		f = ""
	}
	rec := byteJSON(p) + "," + byteJSON(f)
	if rt.Exact {
		rec += ",1"
	}
	return "[" + rec + "]"
}

func byteJSON(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := range len(s) {
		if c := s[i]; c < 0x20 || c > 0x7E || c == '"' || c == '\\' {
			fmt.Fprintf(&b, "\\u%04x", c)
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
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
	lock, err := adapter.CheckLock(t)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := adapter.CheckConsole(t); err != nil {
		return nil, nil, nil, err
	}
	recs, err := authRecords(t.Auth)
	if err != nil {
		return nil, nil, nil, err
	}
	auths := make(map[string]bool, len(recs))
	for id, text := range recs {
		w["auth"][id] = text
		auths[id] = true
	}
	w["hosts"][" daemon"] = t.DaemonBackend
	w["hosts"][" attempts"] = fmt.Sprint(t.Limits.DialAttempts)
	seen := map[string]bool{}
	hasExact := map[string]bool{}
	depth := map[string]int{} // by host key; "" is the routes of every host
	guardList := map[string][]string{}
	for _, rt := range t.Routes {
		h := strings.ToLower(rt.Host)
		if rt.Exact {
			hasExact[h] = true
		}
		depth[h] = max(depth[h], segments(rt.Path))
		// The flag as the core sent it, whatever became of the route here (closed
		// or refused): derived from nothing.
		if rt.Guards {
			guardList[h] = append(guardList[h], guardRec(rt))
		}
	}
	for _, h := range t.Hosts {
		k := strings.ToLower(h.Host)
		if err := checkName(k); err != nil || k == "" {
			return nil, nil, nil, fmt.Errorf("host %q is not valid", h.Host)
		}
		r := hostRec{R: h.RedirectHTTPS, H: h.HSTS, G: h.Guarded, X: hasExact[k], D: max(depth[k], depth[""]), HBA: h.StripBasic, E: h.EdgePeer != "" && t.Edge != nil}
		switch h.Proxied {
		case sdk.ProxiedLock:
			r.P = "l"
		case sdk.ProxiedOpen:
			r.P = "o"
		}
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
		// the guards of this host, then those of every host ("" routes): the list
		// is the host's own record, so a request reads one key and no more
		gl := append(slices.Clone(guardList[k]), guardList[""]...)
		if len(gl) > 0 && h.Guarded {
			r.GD = true
			w["routes"][k+" !"] = "[" + strings.Join(gl, ",") + "]"
		}
		b, _ := json.Marshal(r)
		w["hosts"][k] = string(b)
		// An edge host (13.14): one key "peer|host" that route.js looks up before
		// it reads anything else of a request on the edge listener. A "|" is in no
		// host name, so the key is no host's. A wildcard is never an edge host.
		if h.EdgePeer != "" && t.Edge != nil && !strings.HasPrefix(k, "*") {
			pa, err := netip.ParseAddr(h.EdgePeer)
			if err != nil || !pa.Is4() || pa.String() != h.EdgePeer {
				return nil, nil, nil, fmt.Errorf("host %q: edge_peer is not an IPv4 address", h.Host)
			}
			w["hosts"][h.EdgePeer+"|"+k] = "1"
		}
	}
	if t.Edge != nil {
		if !headerName.MatchString(t.Edge.VisitorHeader) {
			return nil, nil, nil, fmt.Errorf("edge.visitor_header is not a header name")
		}
		w["hosts"][" edge_header"] = t.Edge.VisitorHeader
		// The list of the origin lock (13.15) lives in the dictionary: a changed
		// list is a push, never a reload. Absent when empty: a lock host then
		// answers 403 to everybody.
		if len(lock.Sources) > 0 {
			b, _ := json.Marshal(lock.Ranges())
			w["hosts"][" sources"] = string(b)
		}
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
			PO: rt.PlainOnly, AP: rt.AllowPlainHTTP && rt.Auth == "", SH: rt.SecurityHeaders}
		var ws []int
		for _, b := range rt.Backends {
			if _, err := netip.ParseAddrPort(b.Addr); err != nil {
				return nil, nil, nil, fmt.Errorf("route %s: backend: %w", rt.ID, err)
			}
			w, err := adapter.BackendWeight(b.Weight)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("route %s: backend %s: %w", rt.ID, b.Addr, err)
			}
			rec.B = append(rec.B, b.Addr)
			ws = append(ws, w)
		}
		if !adapter.EqualWeights(ws) {
			rec.BW = ws
		}
		// A route that may be woken has no backend while it sleeps. The id goes
		// into a URL of the hub: only the closed alphabet.
		rec.WK = rt.Wake && len(rt.Backends) == 0 && rt.ToDaemon == "" && adapter.ValidWakeID(rt.ID)
		b, err := recordOf(rt, &rec, auths)
		if err != nil {
			// nginx cannot hold this route's rule: the route stays in the table,
			// closed (no backend, no rule), and is named in the answer.
			field := "rule"
			if !adapter.HasRuleFields(rt) {
				field = "backends" // only the record's size can fail here
			} else if rt.Auth != "" && !auths[rt.Auth] {
				field = "auth"
			}
			refused = append(refused, sdk.ProxyRefusedRoute{ID: rt.ID, Field: field, Reason: "nginx cannot hold the route: " + err.Error()})
			b, _ = json.Marshal(routeRec{ID: rt.ID, M: rt.MaxBodyBytes, T: rt.ResponseTimeoutSeconds,
				PO: rt.PlainOnly, AP: rt.AllowPlainHTTP && rt.Auth == "", SH: rt.SecurityHeaders})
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
func recordOf(rt sdk.ProxyRoute, rec *routeRec, auths map[string]bool) ([]byte, error) {
	if adapter.HasRuleFields(rt) {
		if err := ruleFields(rt, rec, auths); err != nil {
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
