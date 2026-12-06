package main

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// equalWeights sets every weight to 1 when they are all the same: the same
// share, and the configuration of a table without weights.
func equalWeights(bs []backend) {
	ws := make([]int, len(bs))
	for i, b := range bs {
		ws[i] = b.Weight
	}
	if adapter.EqualWeights(ws) {
		for i := range bs {
			bs[i].Weight = 1
		}
	}
}

// Rule H1: nothing from the table reaches haproxy.cfg, a map, crt.list or a
// runtime command unless it was checked here. A value that fails makes the
// WHOLE table invalid (the table in force stays).

const (
	maxAttempts    = 5
	maxHeaderBytes = 65536 // HAProxy pays memory per connection for the buffer
	// HTTP/2 needs a tune.bufsize of at least 16384 in HAProxy; the buffer is
	// header_bytes plus bufsizeExtra (conf.go), so the floor of header_bytes is
	// the difference.
	minBufsize     = 16384
	bufsizeExtra   = 1024
	minHeaderBytes = minBufsize - bufsizeExtra
	maxRoutes      = 20000

	// The response timeout: up to 300 s for any route, longer only with
	// max_requests (pathrule.CheckLongTimeout); a route with none gets 60 s.
	maxPlainTimeoutSeconds = 300
	defaultTimeoutMS       = 60 * 1000

	// The idle time of an upgraded connection: 300 s, and 3600 s on a route with
	// max_requests (and on the daemon's own routes).
	tunnelPlainSeconds = maxPlainTimeoutSeconds
	tunnelLongSeconds  = pathrule.LongTimeout
)

var (
	hostPattern = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// a route path: no space, control character, quote, backslash, ";", "#" or "?"
	pathPattern = regexp.MustCompile(`^/[A-Za-z0-9._~%!$&()*+,=:@/-]*$`)
	certPattern = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,128}$`) // the SDK's pattern: a file name and a crt.list entry
	headerName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
)

// ours are headers the configuration sets itself; a strip line for them would
// collide with the set line.
var ours = map[string]bool{
	"host": true, "x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true,
	"x-request-id": true, "upgrade": true, "connection": true,
	"ulvo-route": true, "ulvo-client": true, "ulvo-scheme": true, "ulvo-request-id": true,
	"ulvo-via": true, "ulvo-access": true,
}

var daemonKeys = map[string]bool{sdk.DaemonServer: true, sdk.DaemonRegistry: true, sdk.DaemonACME: true, sdk.DaemonNotice: true}

type host struct {
	Name     string // lower case; exact or "*.rest"
	TLS      bool
	Cert     string
	Redirect bool
	HSTS     bool
	Guarded  bool // the core's flag: an ambiguous path spelling is answered 400
	HasExact bool // a route of the host is exact: the exact map is looked up for it
	// CaseGuard (flag "c"): the host is guarded and a route of it carries
	// guards, so a path in another case is checked (round 15f-3). Only then.
	CaseGuard bool
	// StripBasic: some route of the host has a password; a Basic Authorization
	// is removed toward the application on every route of it (round 15f-2, S2).
	StripBasic bool
	// EdgePeer (round 14a): the host is an edge host, served on the edge
	// listener to this IPv4 peer only (the line "PEER|HOST" of the map edge).
	EdgePeer string
	// Proxied (round 14c, 13.15): the host is marked: the flag "l" (lock) or
	// "o" (open) of the hosts map. The list of sources is the map `sources`.
	Proxied string
}

type route struct {
	Rules      rules // the fields of protocol 0.3, encoded for the maps (rules.go)
	ID         string
	Host       string // "" is every host (the ACME route)
	Path       string // normalized: "/" or "/a/b" (no trailing slash except the root)
	Backends   []backend
	Daemon     string
	PlainOnly  bool
	AllowPlain bool
	MaxBody    int64
	TimeoutMS  int64
	Sec        byte // 'd' default, 's' strict, 'o' off
	Guards     bool // routes[].guards as sent, kept when the route is closed (round 15f-3)
	// Round 11a: WakeSent is the table's wake flag on a route that was not closed
	// (the hub's: it releases parked requests of such a route when a backend
	// comes). Wake is the route a request is HELD for: WakeSent and no backend
	// (the line of the map wake). WakeSeconds is the wait, 30 when the table
	// has none.
	WakeSent    bool
	Wake        bool
	WakeSeconds int
	WakeGroup   string // the table's wake_group: the hub's share per project (R2)
}

type backend struct {
	Name string // the server's name in HAProxy
	Addr string
	// Weight is 1 to 256; the same for every server of a route whose weights
	// are all equal (they are then 1: the configuration and the runtime calls
	// are the ones of a table without weights).
	Weight int
}

// model is a checked table.
type model struct {
	Daemon string
	Limits sdk.ProxyLimits
	Strip  []string
	Hosts  map[string]host
	Routes map[string]route // by ID
	// Refused are the routes parse installed closed because the rule did not
	// fit a map line (SplitRules' own refusals are added by the caller). They
	// all had rule fields, which the caller took as loaded: ClosedRules is
	// what it takes off the count of RuleRoutes.
	Refused     []sdk.ProxyRefusedRoute
	ClosedRules int
	// Auth are the checked auth records the routes name (round 15f-2), by id.
	Auth map[string]authRec
	// EdgeHeader is the visitor header of the edge listener, lower case; empty
	// when the table has no edge section (round 14a).
	EdgeHeader string
	// Sources are the prefixes of the origin lock (13.15), the lines of the map
	// `sources`; a changed list is a runtime push, never a reload.
	Sources []netip.Prefix
}

// certIDs are the certificates the table needs, sorted.
func (m *model) certIDs() []string {
	set := map[string]bool{}
	for _, h := range m.Hosts {
		if h.TLS {
			set[h.Cert] = true
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// certHosts maps a certificate ID to the sorted host names that use it.
func (m *model) certHosts() map[string][]string {
	out := map[string][]string{}
	for _, h := range m.Hosts {
		if h.TLS {
			out[h.Cert] = append(out[h.Cert], h.Name)
		}
	}
	for _, l := range out {
		slices.Sort(l)
	}
	return out
}

func normPath(p string) string {
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

func checkAddr(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return ap, err
	}
	if ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().IsUnspecified() {
		return ap, fmt.Errorf("%q is not a usable address", s)
	}
	return ap, nil
}

// serverName makes a name HAProxy accepts from a checked address.
func serverName(ap netip.AddrPort) string {
	return strings.NewReplacer("[", "", "]", "").Replace(ap.String())
}

// parse checks every field of a table and builds the model.
func parse(t sdk.ProxyTable) (*model, error) {
	l := t.Limits
	if l.HeaderBytes < minHeaderBytes {
		return nil, fmt.Errorf("limits.header_bytes is %d: this proxy needs at least %d (HAProxy needs a tune.bufsize of at least %d for HTTP/2, and the buffer is header_bytes plus %d)",
			l.HeaderBytes, minHeaderBytes, minBufsize, bufsizeExtra)
	}
	if l.HeaderBytes > maxHeaderBytes || l.HeaderTimeoutSeconds < 1 || l.HeaderTimeoutSeconds > 3600 ||
		l.IdleTimeoutSeconds < 1 || l.IdleTimeoutSeconds > 86400 || l.BodyIdleTimeoutSeconds < 1 || l.BodyIdleTimeoutSeconds > 86400 ||
		l.DialTimeoutSeconds < 1 || l.DialTimeoutSeconds > 600 || l.HTTP2MaxStreams < 1 || l.HTTP2MaxStreams > 1024 {
		return nil, fmt.Errorf("limits are out of range")
	}
	l.DialAttempts = min(max(l.DialAttempts, 1), maxAttempts)
	dap, err := checkAddr(t.DaemonBackend)
	if err != nil {
		return nil, fmt.Errorf("daemon_backend: %w", err)
	}
	lock, err := adapter.CheckLock(t)
	if err != nil {
		return nil, err
	}
	if err := adapter.CheckConsole(t); err != nil {
		return nil, err
	}
	m := &model{Daemon: dap.String(), Limits: l, Hosts: map[string]host{}, Routes: map[string]route{}, Sources: lock.Sources}
	if len(t.Routes) > maxRoutes || len(t.Hosts) > maxRoutes {
		return nil, fmt.Errorf("the table is too large")
	}
	for _, n := range t.StripHeaders {
		n = strings.ToLower(n)
		if !headerName.MatchString(n) {
			return nil, fmt.Errorf("strip_headers: %q is not a header name", n)
		}
		if !ours[n] && !strings.HasPrefix(n, "ulvo-") && !slices.Contains(m.Strip, n) {
			m.Strip = append(m.Strip, n)
		}
	}
	slices.Sort(m.Strip)
	if t.Edge != nil {
		n := strings.ToLower(t.Edge.VisitorHeader)
		if !headerName.MatchString(n) || ours[n] || strings.HasPrefix(n, "ulvo-") {
			return nil, fmt.Errorf("edge.visitor_header: %q is not usable", n)
		}
		m.EdgeHeader = n
	}
	for _, h := range t.Hosts {
		k := strings.ToLower(h.Host)
		if len(k) > 253 || !hostPattern.MatchString(k) {
			return nil, fmt.Errorf("host %q is not valid", h.Host)
		}
		if _, dup := m.Hosts[k]; dup {
			return nil, fmt.Errorf("host %s is listed twice", k)
		}
		r := host{Name: k, Redirect: h.RedirectHTTPS, HSTS: h.HSTS, Guarded: h.Guarded, StripBasic: h.StripBasic, Proxied: h.Proxied}
		switch h.TLS {
		case "on":
			if !certPattern.MatchString(h.Certificate) {
				return nil, fmt.Errorf("host %s: tls on without a valid certificate ID", k)
			}
			r.TLS, r.Cert = true, h.Certificate
		case "off":
		default:
			return nil, fmt.Errorf("host %s: tls must be on or off", k)
		}
		if h.EdgePeer != "" {
			peer, err := checkEdgePeer(h.EdgePeer)
			if err != nil || strings.HasPrefix(k, "*.") {
				return nil, fmt.Errorf("host %s: edge_peer is not valid (an IPv4 address, never on a wildcard)", k)
			}
			r.EdgePeer = peer
			// An edge host is a TLS host on 80 and 443: port 80 always answers 308
			// (only its plain_only routes are served there), whatever redirect_https
			// says and with or without a certificate; without one it is also absent
			// on 443 (PROTOCOL.md 13.14, rule 6).
			r.Redirect = true
		}
		m.Hosts[k] = r
	}
	// Round 15f-2: the auth records. Two of one id refuse the table; a record
	// that fails its check or cannot be written is left out, and every route
	// that names it is installed closed (503) and named in refused (M1).
	m.Auth = map[string]authRec{}
	badAuth := map[string]string{}
	for _, a := range t.Auth {
		if _, dup := m.Auth[a.ID]; dup {
			return nil, fmt.Errorf("auth record listed twice")
		}
		if _, dup := badAuth[a.ID]; dup {
			return nil, fmt.Errorf("auth record listed twice")
		}
		rec, err := checkAuthRecord(a)
		if err == nil && authWriteFails(a.ID) {
			err = errors.New(sdk.ProxyRefusedAuthNotWritten)
			// The record is named too, as well as the routes that name it.
			m.Refused = append(m.Refused, sdk.ProxyRefusedRoute{ID: a.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
		}
		if err != nil {
			badAuth[a.ID] = clipText(err.Error())
			continue
		}
		m.Auth[a.ID] = rec
	}
	authWritesDone()
	seenKey := map[string]bool{}
	exactHosts := map[string]bool{}
	for _, rt := range t.Routes {
		if !idPattern.MatchString(rt.ID) {
			return nil, fmt.Errorf("route ID %q is not valid", rt.ID)
		}
		if _, dup := m.Routes[rt.ID]; dup {
			return nil, fmt.Errorf("route %s is listed twice", rt.ID)
		}
		h := strings.ToLower(rt.Host)
		if h != "" && (len(h) > 253 || !hostPattern.MatchString(h)) {
			return nil, fmt.Errorf("route %s: host is not valid", rt.ID)
		}
		// The root as nginx reads it: "" is "/" (the core itself sends "/"). A path
		// that has text and no leading slash stays invalid.
		rawPath := rt.Path
		if rawPath == "" {
			rawPath = "/"
		}
		if !pathPattern.MatchString(rawPath) || len(rawPath) > 2048 {
			return nil, fmt.Errorf("route %s: path is not valid", rt.ID)
		}
		p := normPath(rawPath)
		if rt.ToDaemon != "" && !daemonKeys[rt.ToDaemon] {
			return nil, fmt.Errorf("route %s: unknown to_daemon key", rt.ID)
		}
		if rt.ToDaemon != "" && len(rt.Backends) > 0 {
			return nil, fmt.Errorf("route %s has backends and to_daemon", rt.ID)
		}
		if rt.MaxBodyBytes < 0 || rt.ResponseTimeoutSeconds < 0 || rt.ResponseTimeoutSeconds > pathrule.LongTimeout {
			return nil, fmt.Errorf("route %s: a limit is out of range", rt.ID)
		}
		wakeSecs, err := wakeSeconds(rt.WakeSeconds)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", rt.ID, err)
		}
		if rt.Wake && rt.ToDaemon != "" {
			return nil, fmt.Errorf("route %s has wake and to_daemon", rt.ID)
		}
		sec := byte('d')
		switch rt.SecurityHeaders {
		case "", sdk.HeadersDefault:
		case sdk.HeadersStrict:
			sec = 's'
		case sdk.HeadersOff:
			sec = 'o'
		default:
			return nil, fmt.Errorf("route %s: security_headers is not valid", rt.ID)
		}
		if h == "" && (!rt.PlainOnly || p == "/") {
			// The route without a host (ACME) is served on port 80 only and
			// only below a path: it must never shadow a host's own routes.
			return nil, fmt.Errorf("route %s: a route without a host must be plain_only with a path", rt.ID)
		}
		key := h + " " + p
		if rt.Exact {
			key += " ="
		}
		if seenKey[key] {
			return nil, fmt.Errorf("route %s: host and path are used twice", rt.ID)
		}
		seenKey[key] = true
		r := route{ID: rt.ID, Host: h, Path: p, Daemon: rt.ToDaemon, PlainOnly: rt.PlainOnly, AllowPlain: rt.AllowPlainHTTP,
			MaxBody: rt.MaxBodyBytes, Sec: sec, Guards: rt.Guards}
		// An edge host is a TLS host on port 80 as well: allow_plain_http does not
		// keep its routes plain there (a plain_only route, the ACME path, stays).
		if hr, ok := m.Hosts[h]; ok && hr.EdgePeer != "" {
			r.AllowPlain = false
		}
		r.TimeoutMS = int64(rt.ResponseTimeoutSeconds) * 1000
		if r.TimeoutMS == 0 {
			// The core sends 0 for the routes that go to the daemon (its API may
			// answer slowly and streams: the long timeout stays there) and for a
			// route it closed. A route to a service always has a value (the core's
			// default is 60 s): without one it gets that default, never the long one.
			r.TimeoutMS = defaultTimeoutMS
			if rt.ToDaemon != "" {
				r.TimeoutMS = pathrule.LongTimeout * 1000
			}
		}
		seenAddr := map[string]bool{}
		for _, b := range rt.Backends {
			ap, err := checkAddr(b.Addr)
			if err != nil {
				return nil, fmt.Errorf("route %s: backend: %w", rt.ID, err)
			}
			n := serverName(ap)
			if seenAddr[n] {
				continue // the same replica twice is one server
			}
			seenAddr[n] = true
			wt, err := adapter.BackendWeight(b.Weight)
			if err != nil {
				return nil, fmt.Errorf("route %s: backend %s: %w", rt.ID, b.Addr, err)
			}
			r.Backends = append(r.Backends, backend{Name: n, Addr: ap.String(), Weight: wt})
		}
		equalWeights(r.Backends)
		rl, field, err := buildRules(rt, p, l)
		// A wait of more than 300 s is the long timeout (the nginx tier above 300):
		// only with max_requests of 1 to MaxLongInFlight, else the route is closed.
		if err == nil && rt.ResponseTimeoutSeconds > maxPlainTimeoutSeconds &&
			(rt.MaxRequests == nil || rt.MaxRequests.Requests < 1 || rt.MaxRequests.Requests > pathrule.MaxLongInFlight) {
			field, err = "timeout", fmt.Errorf("a response timeout over %d seconds needs max_requests of 1 to %d", maxPlainTimeoutSeconds, pathrule.MaxLongInFlight)
		}
		if err == nil && rt.Auth != "" {
			// A password is never answered on port 80 (the redirect is forced), and a
			// route whose record is not here is closed.
			r.AllowPlain = false
			if _, ok := m.Auth[rt.Auth]; !ok {
				field, err = "auth", errors.New(cmp.Or(badAuth[rt.Auth], "the auth record is missing"))
			}
		}
		if err != nil {
			// The rule does not fit this proxy: the route is installed closed
			// (its key stays, it answers 503) and the rest of the table holds.
			m.Refused = append(m.Refused, sdk.ProxyRefusedRoute{ID: rt.ID, Field: field, Reason: clipText(err.Error())})
			r.Backends, r.Daemon, r.Rules = nil, "", rules{Exact: rt.Exact}
			m.ClosedRules++
		} else {
			r.Rules = rl
		}
		// Round 11a: a closed route (installed with no backend, answering 503) is
		// never held and never woken.
		if err == nil && rt.Wake {
			r.WakeSent, r.WakeSeconds, r.WakeGroup = true, wakeSecs, rt.WakeGroup
			r.Wake = len(r.Backends) == 0
		}
		m.Routes[rt.ID] = r
		if rt.Exact && h != "" {
			exactHosts[h] = true
		}
		if h != "" {
			if _, ok := m.Hosts[h]; !ok {
				m.Hosts[h] = host{Name: h}
			}
		}
	}
	for h := range exactHosts {
		hr := m.Hosts[h]
		hr.HasExact = true
		m.Hosts[h] = hr
	}
	for _, r := range m.Routes {
		if hr, ok := m.Hosts[r.Host]; ok && r.Guards && hr.Guarded && r.Host != "" {
			hr.CaseGuard = true
			m.Hosts[r.Host] = hr
		}
	}
	return m, nil
}

func countBackends(m *model) int {
	n := 0
	for _, r := range m.Routes {
		n += len(r.Backends)
	}
	return n
}
