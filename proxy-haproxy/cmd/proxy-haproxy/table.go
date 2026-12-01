package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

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
	"podos-route": true, "podos-client": true, "podos-scheme": true, "podos-request-id": true,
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
}

type backend struct {
	Name string // the server's name in HAProxy
	Addr string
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
	m := &model{Daemon: dap.String(), Limits: l, Hosts: map[string]host{}, Routes: map[string]route{}}
	if len(t.Routes) > maxRoutes || len(t.Hosts) > maxRoutes {
		return nil, fmt.Errorf("the table is too large")
	}
	for _, n := range t.StripHeaders {
		n = strings.ToLower(n)
		if !headerName.MatchString(n) {
			return nil, fmt.Errorf("strip_headers: %q is not a header name", n)
		}
		if !ours[n] && !strings.HasPrefix(n, "podos-") && !slices.Contains(m.Strip, n) {
			m.Strip = append(m.Strip, n)
		}
	}
	slices.Sort(m.Strip)
	for _, h := range t.Hosts {
		k := strings.ToLower(h.Host)
		if len(k) > 253 || !hostPattern.MatchString(k) {
			return nil, fmt.Errorf("host %q is not valid", h.Host)
		}
		if _, dup := m.Hosts[k]; dup {
			return nil, fmt.Errorf("host %s is listed twice", k)
		}
		r := host{Name: k, Redirect: h.RedirectHTTPS, HSTS: h.HSTS, Guarded: h.Guarded}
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
		m.Hosts[k] = r
	}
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
		if !pathPattern.MatchString(rt.Path) || len(rt.Path) > 2048 {
			return nil, fmt.Errorf("route %s: path is not valid", rt.ID)
		}
		p := normPath(rt.Path)
		if rt.ToDaemon != "" && !daemonKeys[rt.ToDaemon] {
			return nil, fmt.Errorf("route %s: unknown to_daemon key", rt.ID)
		}
		if rt.ToDaemon != "" && len(rt.Backends) > 0 {
			return nil, fmt.Errorf("route %s has backends and to_daemon", rt.ID)
		}
		if rt.MaxBodyBytes < 0 || rt.ResponseTimeoutSeconds < 0 || rt.ResponseTimeoutSeconds > 86400 {
			return nil, fmt.Errorf("route %s: a limit is out of range", rt.ID)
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
			MaxBody: rt.MaxBodyBytes, Sec: sec}
		r.TimeoutMS = int64(rt.ResponseTimeoutSeconds) * 1000
		if r.TimeoutMS == 0 {
			r.TimeoutMS = 3600 * 1000 // the daemon decides: the longest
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
			r.Backends = append(r.Backends, backend{Name: n, Addr: ap.String()})
		}
		rl, field, err := buildRules(rt, p, l)
		if err != nil {
			// The rule does not fit this proxy: the route is installed closed
			// (its key stays, it answers 503) and the rest of the table holds.
			m.Refused = append(m.Refused, sdk.ProxyRefusedRoute{ID: rt.ID, Field: field, Reason: clipText(err.Error())})
			r.Backends, r.Daemon, r.Rules = nil, "", rules{Exact: rt.Exact}
			m.ClosedRules++
		} else {
			r.Rules = rl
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
	return m, nil
}

func countBackends(m *model) int {
	n := 0
	for _, r := range m.Routes {
		n += len(r.Backends)
	}
	return n
}
