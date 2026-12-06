package sdktest

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// refProxy is a tiny proxy in Go (net/http/httputil) that implements the
// proxy extension point. It exists to prove the suites on a machine without
// nginx: a suite that the reference proxy passes is satisfiable, one that it
// fails on a case is a case that Go's HTTP server cannot meet (see
// TestReferenceProxyGaps). It is test-only.

type refSnap struct {
	table sdk.ProxyTable
	hosts map[string]sdk.ProxyHost
	byHst map[string][]sdk.ProxyRoute // longest path first
	certs map[string]*tls.Certificate
	rr    map[string]*atomic.Uint32
	auth  map[string]pathrule.AuthRecord
	acc   map[string]string // route id -> access mode
	// the paths of the routes that carry guards, per host (round 15f-3); the
	// flag is used as sent, never derived from the other fields
	guards map[string][]pathrule.GuardPath
}

type refProxy struct {
	dir string

	mu      sync.Mutex
	started bool
	snap    atomic.Pointer[refSnap]
	client  *sdk.Client
	since   time.Time
	servers []*http.Server
	files   []sdk.Listener
	httpsLn string
	limits  sdk.ProxyLimits
	stopped chan struct{}

	inflight sync.Map // route id -> *atomic.Int64
	linesMu  sync.Mutex
	lines    []sdk.ProxyLine
	lastG    map[string]int
	meter    *adapter.Meter // counts every request, like the adapter of the real plugins
	x        refExtra
}

func newRefProxy(dir string) *refProxy {
	return &refProxy{dir: dir, stopped: make(chan struct{}), lastG: map[string]int{}, meter: adapter.NewMeter(nil, nil)}
}

func (p *refProxy) gauge(id string) *atomic.Int64 {
	v, _ := p.inflight.LoadOrStore(id, new(atomic.Int64))
	return v.(*atomic.Int64)
}

type refCtx struct{}

type refInfo struct {
	route  sdk.ProxyRoute
	snap   *refSnap
	secure bool
	client string
	rid    string
	cands  []string
	// chosen is written by the transport's dial, which can still run when the
	// handler has ended (the visitor left): under chosenMu.
	chosenMu sync.Mutex
	chosen   string
	limits   sdk.ProxyLimits
	// kill unblocks the read of the visitor's body when the backend breaks:
	// Go would otherwise wait for the visitor before it reports the error.
	kill func()
	// the cleaned path and query of the request, for the rewrite
	clean, rawQuery string
	// the reason of the request line, and the response timeout
	reason   string
	timer    *time.Timer
	timedOut atomic.Bool
	strip    bool // the host removes a Basic Authorization
}

func (i *refInfo) chosenAddr() string {
	i.chosenMu.Lock()
	defer i.chosenMu.Unlock()
	return i.chosen
}

// applyRuleHeaders makes the changes of a rule: remove, then set, then add.
func applyRuleHeaders(h http.Header, rh *sdk.ProxyHeaders) {
	if rh == nil {
		return
	}
	for _, n := range rh.Remove {
		h.Del(n)
	}
	for _, kv := range rh.Set {
		h.Del(kv[0])
		h.Add(kv[0], kv[1])
	}
	for _, kv := range rh.Add {
		h.Add(kv[0], kv[1])
	}
}

// deadConn tells the request that its backend connection broke.
type deadConn struct {
	net.Conn
	kill func()
	once sync.Once
}

func (c *deadConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		c.once.Do(c.kill)
	}
	return n, err
}

func (p *refProxy) Apply(ctx context.Context, t sdk.ProxyTable) (sdk.ProxyApplied, error) {
	cl := sdk.ClientFrom(ctx)
	split, err := adapter.SplitRulesWith(t, pathrule.Features)
	if err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
	}
	if len(split.Table.Auth) > 0 && p.x.failing.CompareAndSwap(true, false) {
		split.RefuseAuth(split.Table.Auth[0].ID) // the write of the first record fails
	}
	t = split.Table
	s := &refSnap{table: t, hosts: map[string]sdk.ProxyHost{}, byHst: map[string][]sdk.ProxyRoute{},
		certs: map[string]*tls.Certificate{}, rr: map[string]*atomic.Uint32{},
		auth: map[string]pathrule.AuthRecord{}, acc: map[string]string{}, guards: map[string][]pathrule.GuardPath{}}
	for _, a := range t.Auth {
		s.auth[a.ID] = adapter.AuthRecord(a)
	}
	for _, r := range t.Routes {
		s.acc[r.ID] = r.Access
	}
	for _, h := range t.Hosts {
		s.hosts[strings.ToLower(h.Host)] = h
		if h.TLS != "on" {
			continue
		}
		c, err := cl.ProxyCertificate(ctx, h.Certificate)
		if err != nil {
			return sdk.ProxyApplied{}, err
		}
		pair, err := tls.X509KeyPair([]byte(c.ChainPEM), []byte(c.PrivateKeyPEM))
		if err != nil {
			return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeFailed, "certificate does not load")
		}
		s.certs[strings.ToLower(h.Host)] = &pair
	}
	for _, r := range t.Routes {
		h := strings.ToLower(r.Host)
		r.Path = pathrule.Key(r.Path) // "/" is the root, which is "" for pathrule
		s.byHst[h] = append(s.byHst[h], r)
		if r.Guards {
			s.guards[h] = append(s.guards[h], pathrule.GuardPath{Path: r.Path, Exact: r.Exact})
		}
		s.rr[r.ID] = new(atomic.Uint32)
	}
	for _, l := range s.byHst {
		// the longest path first; an exact route before a prefix route of the same path
		sort.SliceStable(l, func(i, j int) bool {
			if len(l[i].Path) != len(l[j].Path) {
				return len(l[i].Path) > len(l[j].Path)
			}
			return l[i].Exact && !l[j].Exact
		})
	}
	p.meter.SetTable(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.client = cl
	if !p.started {
		p.limits = t.Limits
		p.snap.Store(s)
		ls, err := sdk.ListenersIn(ctx, p.dir)
		if err != nil {
			return sdk.ProxyApplied{}, err
		}
		p.files = ls
		if err := p.serve(ls); err != nil {
			return sdk.ProxyApplied{}, err
		}
		p.started, p.since = true, time.Now().UTC()
		go p.flusher()
	}
	p.snap.Store(s)
	return sdk.ProxyApplied{Generation: t.Generation, RuleRoutes: split.RuleRoutes, Refused: split.Refused}, nil
}

func (p *refProxy) Status(ctx context.Context) (sdk.ProxyStatus, error) {
	s := p.snap.Load()
	st := sdk.ProxyStatus{Software: "refproxy", SoftwareVersion: "0", Workers: 1}
	if s == nil {
		return st, nil
	}
	st.Running, st.Generation, st.Since, st.Routes = true, s.table.Generation, p.since, len(s.table.Routes)
	for _, r := range s.table.Routes {
		st.Backends += len(r.Backends)
	}
	p.x.sc.Fill(&st)
	return st, nil
}

func (p *refProxy) serve(ls []sdk.Listener) error {
	for _, l := range ls {
		ln, err := net.FileListener(l.File)
		if err != nil {
			return err
		}
		secure := l.Name == "https"
		srv := &http.Server{
			Handler:           p.handler(secure),
			ReadHeaderTimeout: time.Duration(p.limits.HeaderTimeoutSeconds) * time.Second,
			IdleTimeout:       time.Duration(p.limits.IdleTimeoutSeconds) * time.Second,
			MaxHeaderBytes:    p.limits.HeaderBytes,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		if secure {
			p.httpsLn = ln.Addr().String()
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: p.getCert}
			srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: p.limits.HTTP2MaxStreams}
			go func() { _ = srv.ServeTLS(ln, "", "") }()
		} else {
			go func() { _ = srv.Serve(ln) }()
		}
		p.servers = append(p.servers, srv)
	}
	return nil
}

func (p *refProxy) getCert(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := p.snap.Load()
	name := strings.ToLower(h.ServerName)
	if c, ok := s.certs[name]; ok && name != "" {
		return c, nil
	}
	if i := strings.IndexByte(name, '.'); i > 0 { // an exact host has its own certificate; others use the wildcard's
		if c, ok := s.certs["*"+name[i:]]; ok {
			return c, nil
		}
	}
	return nil, errors.New("unknown name")
}

func (p *refProxy) close() {
	for _, s := range p.servers {
		_ = s.Close()
	}
	for _, l := range p.files {
		_ = l.File.Close()
	}
	close(p.stopped)
}

func hostOnly(h string) string {
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	return strings.ToLower(h)
}

type refRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *refRecorder) WriteHeader(c int) {
	if r.status == 0 {
		r.status = c
	}
	r.ResponseWriter.WriteHeader(c)
}

func (r *refRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *refRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (p *refProxy) handler(secure bool) http.Handler {
	var rid atomic.Uint64
	rp := &httputil.ReverseProxy{
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: p.dial},
		Rewrite: func(pr *httputil.ProxyRequest) {
			info := pr.In.Context().Value(refCtx{}).(*refInfo)
			out := pr.Out
			out.URL.Scheme, out.URL.Host, out.Host = "http", "route", pr.In.Host
			if info.route.Rewrite != "" {
				up, q, _ := strings.Cut(pathrule.Upstream(info.route.Path, info.route.Rewrite, info.clean, info.rawQuery), "?")
				out.URL.RawPath = up
				out.URL.Path, _ = url.PathUnescape(up)
				out.URL.RawQuery = q
			}
			for _, n := range info.snap.table.StripHeaders {
				out.Header.Del(n)
			}
			changeRequestHeaders(out.Header, info.route.RequestHeaders)
			if info.route.Auth != "" || (info.strip && pathrule.HasBasic(out.Header.Get("Authorization"))) {
				out.Header.Del("Authorization")
			}
			for k := range out.Header {
				if strings.Contains(k, "_") || strings.HasPrefix(strings.ToLower(k), "ulvo-") {
					delete(out.Header, k)
				}
			}
			out.Header.Set("X-Forwarded-For", info.client)
			out.Header.Set("X-Forwarded-Host", pr.In.Host)
			out.Header.Set("X-Forwarded-Proto", map[bool]string{true: "https", false: "http"}[info.secure])
			out.Header.Set("X-Request-Id", info.rid)
			if info.route.ToDaemon != "" {
				out.Header.Set(sdk.HeaderRoute, info.route.ToDaemon)
				out.Header.Set(sdk.HeaderClient, info.client)
				out.Header.Set(sdk.HeaderScheme, map[bool]string{true: "https", false: "http"}[info.secure])
				out.Header.Set("Ulvo-Request-Id", info.rid)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			info := resp.Request.Context().Value(refCtx{}).(*refInfo)
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			if info.timer != nil {
				info.timer.Stop() // the timeout is for the response's headers
			}
			applyRuleHeaders(resp.Header, info.route.ResponseHeaders)
			p.answerFilters(resp.Header, &info.route)
			addSecurityHeaders(resp.Header, info)
			return nil
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// Without this, Go's server waits for the rest of the visitor's
			// body before it sends the answer.
			w.Header().Set("Connection", "close")
			info, _ := r.Context().Value(refCtx{}).(*refInfo)
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				if info != nil {
					info.reason = sdk.ReasonBodyTooLarge
				}
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if info != nil && info.timedOut.Load() {
				info.reason = sdk.ReasonResponseTimeout
				http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
				return
			}
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		snap := p.snap.Load()
		start := time.Now()
		// Go drops Content-Length when Transfer-Encoding is there; the
		// connection is closed after the answer (RFC 9112 6.3).
		if len(r.TransferEncoding) > 0 {
			w.Header().Set("Connection", "close")
		}
		// Many small header lines pass MaxHeaderBytes; the count is bounded
		// here (not every Go release bounds it itself).
		lines := 0
		for _, v := range r.Header {
			lines += len(v)
		}
		if lines > 200 {
			http.Error(w, "request header fields too large", http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "ulvo-") {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
		}
		// more than one Authorization line is 400 on every host (13.13): which
		// line the application reads is not for the proxy to guess
		if len(r.Header.Values("Authorization")) > 1 {
			p.refuseUnrouted(w, http.StatusBadRequest, "bad request", start)
			return
		}
		if up := r.Header.Values("Upgrade"); len(up) > 0 && (len(up) != 1 || !strings.EqualFold(strings.TrimSpace(up[0]), "websocket")) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// the path is cleaned once, by the shared function; an invalid one is 400
		rawPath, rawQuery, _ := strings.Cut(r.RequestURI, "?")
		clean, cleanOK := pathrule.CleanPath(rawPath)
		// a raw "#" is no spelling of a path: an application that cuts a
		// fragment would read another path (the core's cleaner will say so too)
		if strings.Contains(r.RequestURI, "#") {
			cleanOK = false
		}
		if !cleanOK {
			p.refuseUnrouted(w, http.StatusBadRequest, "bad request", start)
			return
		}
		host, _ := pathrule.HostKey(r.Host)
		if secure && r.TLS != nil && !strings.EqualFold(r.TLS.ServerName, host) {
			p.refuseUnrouted(w, http.StatusMisdirectedRequest, "misdirected request", start)
			return
		}
		// an exact host never falls through to its wildcard
		hkey := host
		h, ok := snap.hosts[hkey]
		if i := strings.IndexByte(host, '.'); !ok && i > 0 {
			hkey = "*" + host[i:]
			h, ok = snap.hosts[hkey]
		}
		if !ok {
			p.countUnrouted(w, r, start)
			return
		}
		if secure && h.TLS != "on" {
			p.refuseUnrouted(w, http.StatusMisdirectedRequest, "misdirected request", start)
			return
		}
		if strings.HasPrefix(clean, pathrule.ReservedPrefix) {
			p.countUnrouted(w, r, start)
			return
		}
		var route *sdk.ProxyRoute
		key := pathrule.Key(clean)
		for i, c := range snap.byHst[hkey] {
			if pathrule.Covers(c.Path, c.Exact, key) && !(secure && c.PlainOnly) {
				route = &snap.byHst[hkey][i]
				break
			}
		}
		// a path of another case that a guard covers when both are folded (round
		// 15f-3): the route is the one matched as written, none when none matches
		matched := -1
		if route != nil {
			matched = len(route.Path)
		}
		_, shadowed := pathrule.CaseShadowed(snap.guards[hkey], key, matched)
		shadowed = shadowed && h.Guarded
		if route == nil {
			if shadowed {
				p.refuseUnrouted(w, http.StatusBadRequest, "bad request", start)
			} else {
				p.countUnrouted(w, r, start)
			}
			return
		}
		// a route with a password on a host with TLS never answers its 401 on
		// port 80: 308 whatever the host's redirect flag says (13.13)
		if !secure && ((h.RedirectHTTPS && !route.PlainOnly && !route.AllowPlainHTTP) || (h.TLS == "on" && route.Auth != "")) {
			target := "https://" + host
			if _, port, _ := net.SplitHostPort(p.httpsLn); port != "" && port != "443" {
				target += ":" + port
			}
			http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
		if !secure && !route.AllowPlainHTTP && h.TLS == "on" {
			http.NotFound(w, r)
			return
		}
		if h.Guarded && (pathrule.Ambiguous(rawPath) || shadowed) {
			// the 400 of the guard has the id of the route the cleaned path chose
			p.refuseWith(w, r, route, start, http.StatusBadRequest, sdk.ReasonBadRequest, "bad request", nil, "req-"+strconv.FormatUint(rid.Add(1), 36))
			return
		}
		refuse := func(status int, reason string, body string) {
			h := w.Header()
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			p.addLine(sdk.ProxyLine{ID: route.ID, Time: start.UTC(), Method: r.Method, Host: host, Path: r.URL.Path, Status: status, Reason: reason,
				DurationMS: time.Since(start).Milliseconds(), Client: hostOnlyAddr(r.RemoteAddr), RequestID: "req-" + strconv.FormatUint(rid.Add(1), 36)})
		}
		if route.AllowSet || len(route.Allow) > 0 || len(route.Deny) > 0 {
			ap, _ := netip.ParseAddrPort(r.RemoteAddr)
			allow, _ := pathrule.ParseRanges(route.Allow)
			deny, _ := pathrule.ParseRanges(route.Deny)
			if !pathrule.Allowed(route.AllowSet, allow, deny, pathrule.Peer(ap.Addr())) {
				refuse(http.StatusForbidden, sdk.ReasonAddress, "403 Forbidden")
				return
			}
		}
		if p.guard(w, r, route, snap, start, "req-"+strconv.FormatUint(rid.Add(1), 36)) {
			return
		}
		if r.ContentLength > route.MaxBodyBytes {
			refuse(http.StatusRequestEntityTooLarge, sdk.ReasonBodyTooLarge, "request body too large")
			return
		}
		if a := route.Answer; a != nil {
			hd := w.Header()
			hd.Set("Content-Type", "text/plain; charset=utf-8")
			applyRuleHeaders(hd, route.ResponseHeaders)
			if a.Location != "" {
				// One Location, the redirect's own: it comes after the rule's
				// headers and replaces any the rule set or added.
				hd.Set("Location", pathrule.Location(pathrule.Answer{Status: a.Status, Location: a.Location, KeepPath: a.KeepPath}, route.Path, clean, rawQuery))
			}
			addSecurityHeaders(hd, &refInfo{route: *route, snap: snap, secure: secure})
			w.WriteHeader(a.Status)
			_, _ = io.WriteString(w, strconv.Itoa(a.Status)+" "+http.StatusText(a.Status))
			p.addLine(sdk.ProxyLine{ID: route.ID, Time: start.UTC(), Method: r.Method, Host: host, Path: r.URL.Path, Status: a.Status, Reason: sdk.ReasonRule,
				DurationMS: time.Since(start).Milliseconds(), Client: hostOnlyAddr(r.RemoteAddr), RequestID: "req-" + strconv.FormatUint(rid.Add(1), 36)})
			return
		}
		if mx := route.MaxRequests; mx != nil {
			if p.x.lost.Load() || !p.x.acquire(mx.ID, mx.Requests) {
				p.refuseWith(w, r, route, start, 503, sdk.ReasonBusy, "service busy", nil, "req-"+strconv.FormatUint(rid.Add(1), 36))
				return
			}
			defer p.x.release(mx.ID)
		}
		// NopCloser: the transport closes the body when a backend fails, and
		// Go's server would then wait for the rest of the visitor's body.
		r.Body = io.NopCloser(http.MaxBytesReader(w, r.Body, route.MaxBodyBytes))
		g := p.gauge(route.ID)
		g.Add(1)
		defer g.Add(-1)

		info := &refInfo{route: *route, snap: snap, secure: secure, rid: "req-" + strconv.FormatUint(rid.Add(1), 36), limits: p.limits, strip: h.StripBasic}
		info.client, _, _ = net.SplitHostPort(r.RemoteAddr)
		rec := &refRecorder{ResponseWriter: w}
		rc := http.NewResponseController(w)
		info.kill = func() { _ = rc.SetReadDeadline(time.Unix(1, 0)) }
		// bytes with headers, as the real proxies count them (about)
		in := int64(len(r.Method) + len(r.RequestURI) + len(r.Host) + 20)
		for k, v := range r.Header {
			in += int64(len(k) + 4 + len(strings.Join(v, ", ")))
		}
		if r.ContentLength > 0 {
			in += r.ContentLength
		}
		if route.ToDaemon != "" {
			info.cands = []string{snap.table.DaemonBackend}
		} else if n := len(route.Backends); n > 0 {
			c := int(snap.rr[route.ID].Add(1) - 1)
			first := c % n
			if sum := weightSum(route.Backends); sum != n {
				// weights: the c-th request takes slot c mod sum (exact over sum requests)
				x := c % sum
				for first = 0; first < n-1 && x >= max(route.Backends[first].Weight, 1); first++ {
					x -= max(route.Backends[first].Weight, 1)
				}
			}
			for i := 0; i < n && i < p.limits.DialAttempts; i++ {
				info.cands = append(info.cands, route.Backends[(first+i)%n].Addr)
			}
		}
		info.clean, info.rawQuery = clean, rawQuery
		if len(info.cands) == 0 {
			info.reason = sdk.ReasonNoBackend
			http.Error(rec, "service unavailable", http.StatusServiceUnavailable)
		} else {
			cctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			if s := route.ResponseTimeoutSeconds; s > 0 {
				info.timer = time.AfterFunc(time.Duration(s)*time.Second, func() { info.timedOut.Store(true); cancel() })
				defer info.timer.Stop()
			}
			ctx := context.WithValue(cctx, refCtx{}, info)
			rp.ServeHTTP(rec, r.WithContext(ctx))
		}
		if rec.status == 0 && r.Header.Get("Upgrade") != "" {
			rec.status = 101
		}
		p.addLine(sdk.ProxyLine{
			ID: route.ID, Time: start.UTC(), Method: r.Method, Host: host, Path: r.URL.Path, Status: rec.status,
			DurationMS: time.Since(start).Milliseconds(), BytesIn: in, BytesOut: rec.bytes, Client: info.client,
			Backend: info.chosenAddr(), RequestID: info.rid, Reason: info.reason,
		})
	})
}

// dial tries the candidates of the request in order; nothing has been sent
// when it fails, so trying the next one is safe.
func (p *refProxy) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	info := ctx.Value(refCtx{}).(*refInfo)
	var last error
	for _, addr := range info.cands {
		d := net.Dialer{Timeout: time.Duration(info.limits.DialTimeoutSeconds) * time.Second}
		c, err := d.DialContext(ctx, network, addr)
		if err == nil {
			info.chosenMu.Lock()
			info.chosen = addr
			info.chosenMu.Unlock()
			return &deadConn{Conn: c, kill: info.kill}, nil
		}
		last = err
	}
	return nil, last
}

func addSecurityHeaders(h http.Header, info *refInfo) {
	setMissing := func(k, v string) {
		if slices.Contains(info.route.NoDefaultHeaders, strings.ToLower(k)) {
			return // the rule named it (set, add or remove)
		}
		if _, ok := h[http.CanonicalHeaderKey(k)]; !ok {
			h.Set(k, v)
		}
	}
	host := hostOnly(info.route.Host)
	hsts := info.snap.hosts[host].HSTS && info.secure
	switch info.route.SecurityHeaders {
	case sdk.HeadersOff:
	case sdk.HeadersStrict:
		if hsts {
			setMissing("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		setMissing("X-Content-Type-Options", "nosniff")
		setMissing("X-Frame-Options", "DENY")
		setMissing("Referrer-Policy", "strict-origin-when-cross-origin")
		setMissing("Cross-Origin-Opener-Policy", "same-origin")
		setMissing("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	default:
		if hsts {
			setMissing("Strict-Transport-Security", "max-age=31536000")
		}
		setMissing("X-Content-Type-Options", "nosniff")
		setMissing("X-Frame-Options", "SAMEORIGIN")
		setMissing("Referrer-Policy", "strict-origin-when-cross-origin")
	}
}

// addLine counts the request and keeps the line when the Meter lets it pass.
func (p *refProxy) addLine(l sdk.ProxyLine) {
	if !p.meter.Observe(adapter.Prefix{ID: l.ID, Status: l.Status, Duration: time.Duration(l.DurationMS) * time.Millisecond,
		BytesIn: l.BytesIn, BytesOut: l.BytesOut, Backend: l.Backend, Reason: l.Reason}) {
		return
	}
	p.linesMu.Lock()
	p.lines = append(p.lines, l)
	p.linesMu.Unlock()
}

// refuseUnrouted answers a refusal made before a route is known and counts it
// as a request no route took.
func (p *refProxy) refuseUnrouted(w http.ResponseWriter, status int, text string, start time.Time) {
	rec := &refRecorder{ResponseWriter: w}
	http.Error(rec, text, status)
	p.meter.Observe(adapter.Prefix{Status: status, Duration: time.Since(start), BytesOut: rec.bytes})
}

// countUnrouted answers 404 for a host or path no route took and counts it.
func (p *refProxy) countUnrouted(w http.ResponseWriter, r *http.Request, start time.Time) {
	rec := &refRecorder{ResponseWriter: w}
	http.NotFound(rec, r)
	p.meter.Observe(adapter.Prefix{Status: 404, Duration: time.Since(start),
		BytesIn: int64(len(r.Method) + len(r.RequestURI) + len(r.Host) + 20), BytesOut: rec.bytes})
}

// flusher sends the request lines and the gauges every 300 ms.
func (p *refProxy) flusher() {
	tk := time.NewTicker(300 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-p.stopped:
			return
		case <-tk.C:
		}
		// the proxy line, then the counter lines, first in the call (S8)
		cs, px, pok := p.meter.Flush()
		out := cs
		if pok {
			out = append([]sdk.ProxyLine{px}, cs...)
		}
		p.linesMu.Lock()
		out = append(out, p.lines...)
		p.lines = nil
		p.linesMu.Unlock()
		for _, r := range p.snap.Load().table.Routes {
			v := int(p.gauge(r.ID).Load())
			if last, ok := p.lastG[r.ID]; (!ok && v != 0) || (ok && last != v) {
				p.lastG[r.ID] = v
				n := v
				out = append(out, sdk.ProxyLine{ID: r.ID, InFlight: &n})
			}
		}
		if len(out) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			p.mu.Lock()
			cl := p.client
			p.mu.Unlock()
			_ = cl.ProxyRequests(ctx, out)
			cancel()
		}
	}
}

// refFeatures is every rule feature but "edge", "lock", "console" and "wake":
// the reference proxy has no edge listener, no origin lock, no console route
// and holds no request for a sleeping service, so it must not declare these
// features: their groups would run.
var refFeatures = slices.DeleteFunc(slices.Clone(pathrule.Features), func(s string) bool {
	return s == sdk.FeatureEdge || s == sdk.FeatureLock || s == sdk.FeatureConsole || s == sdk.FeatureWake
})

// refTarget is the reference proxy as a ProxyTarget.
func refTarget(skip map[string]string) ProxyTarget {
	return ProxyTarget{
		Manifest: Manifest{Name: "refproxy", Version: "0.0.1", Protocols: []string{sdk.ProtocolVersion},
			ExtensionPoints: []string{sdk.ExtProxy}, Capabilities: []string{sdk.CapProxy}, Features: refFeatures},
		Skip: skip,
		Control: func(dir string) ProxyTestControl {
			p, _ := refProxies.Load(dir)
			return refCtl{p.(*refProxy)}
		},
		Start: func(t testing.TB, dir string) func() {
			p := newRefProxy(dir)
			refProxies.Store(dir, p)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = sdk.RunWith(ctx, sdk.Plugin{Name: "refproxy", Version: "0.0.1", Proxy: p, Features: refFeatures}, sdk.Options{Dir: dir, Log: io.Discard, SamePIDNamespace: true})
			}()
			return func() {
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				p.close()
			}
		},
	}
}

// The reference proxy runs both suites. gaps lists what Go's HTTP server
// cannot do; every entry is a case the real plugins must pass anyway.
var refGaps = map[string]string{
	"transfer_encoding_with_content_length_refused": "Go's server accepts both headers and drops Content-Length; a handler cannot see it",
	// The reference proxy sends the fields of round 15d only; the access
	// cases (round 15e) are for the real proxies.
	"access_line_fields":          "the reference proxy does not send user_agent, referer, upstream_ms",
	"access_line_long_url":        "the reference proxy has no log line buffer to overrun",
	"access_line_reasons":         "the reference proxy sets no reason",
	"access_line_tls_and_hostile": "the reference proxy does not send user_agent and referer",
	"access_mode_off_and_errors":  "the reference proxy ignores the route's access mode",
	// Go's URL type writes a backslash of the request target as %5C
	"rules_clean_path_unguarded/open/backslash/80":  "Go's reverse proxy cannot send a raw backslash",
	"rules_clean_path_unguarded/open/backslash/443": "Go's reverse proxy cannot send a raw backslash",
}

func TestReferenceProxyConformance(t *testing.T) { RunProxyConformance(t, refTarget(refGaps)) }
func TestReferenceProxyHardening(t *testing.T)   { RunProxyHardening(t, refTarget(refGaps)) }

func hostOnlyAddr(a string) string {
	h, _, _ := net.SplitHostPort(a)
	return h
}

func weightSum(bs []sdk.ProxyBackend) int {
	s := 0
	for _, b := range bs {
		s += max(b.Weight, 1)
	}
	return s
}
