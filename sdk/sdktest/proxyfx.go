package sdktest

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// ProxyTarget describes the proxy plugin under test. The plugin brings its
// own proxy binary; the suites need none.
type ProxyTarget struct {
	// Manifest is the manifest data the fake core checks in hello: the
	// extension point "proxy" and the capability "proxy".
	Manifest Manifest
	// Start starts the REAL plugin (its adapter and the proxy it controls)
	// with PODOS_PLUGIN_DIR set to dir, the directory of the fake core, and
	// returns without waiting for it. The returned function stops the plugin
	// and everything it started; the suite calls it when the case ends. A
	// plugin runs in a fresh process for every case.
	Start func(t testing.TB, dir string) (stop func())
	// Skip names cases that this plugin knowingly cannot pass, each with the
	// reason (shown in the test output). Every entry is a finding to be
	// listed in the round's report, not a way to hide a failure.
	Skip map[string]string
	// Control returns the test-build interface of the plugin Start started
	// with that dir (round 15f-2: see ProxyTestControl). A nil Control, or one
	// that returns nil, fails the cases that need it, unless Skip names them.
	Control func(dir string) ProxyTestControl
}

// pcase is one named case of a suite.
type pcase struct {
	name string
	run  func(t *testing.T, f *pfx)
}

// replacements maps a replacing case to the case it stands in for. A
// replacing case runs only when the plugin lists the replaced case in Skip
// (the skip is then not a plain gap: the replacing case says what the proxy
// does instead); otherwise it is skipped.
var replacements = map[string]string{
	"transfer_encoding_with_content_length_framed_once": "transfer_encoding_with_content_length_refused",
}

func runProxyCases(t *testing.T, tg ProxyTarget, cases []pcase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if old, ok := replacements[c.name]; ok {
				if _, skipped := tg.Skip[old]; !skipped {
					t.Skipf("replaces %s, which this plugin does not skip", old)
				}
			}
			if why, ok := tg.Skip[c.name]; ok {
				t.Skipf("known gap of this plugin: %s", why)
			}
			f := newPfx(t, tg)
			c.run(t, f)
		})
	}
}

func caseNames(cs []pcase) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.name
	}
	return out
}

// pfx is the fixture of one case: a fake core, a running plugin and the
// backends the case starts.
type pfx struct {
	t      *testing.T
	core   *Core
	daemon *backend
	limits sdk.ProxyLimits
	served bool
	skip   map[string]string // ProxyTarget.Skip: also names sub-cases
	ctlFn  func(dir string) ProxyTestControl
}

// defaultStrip is the list of request header names the core sends in
// strip_headers (lower case).
var defaultStrip = []string{
	"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
	"x-forwarded-server", "x-forwarded-prefix", "x-forwarded-ssl", "x-forwarded-scheme",
	"front-end-https", "x-real-ip", "true-client-ip", "x-client-ip", "x-original-url",
	"x-rewrite-url", "x-originating-ip", "x-request-id",
}

func defaultLimits() sdk.ProxyLimits {
	return sdk.ProxyLimits{
		HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
		BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32,
	}
}

func newPfx(t *testing.T, tg ProxyTarget) *pfx {
	t.Helper()
	m := tg.Manifest
	if !contains(m.ExtensionPoints, sdk.ExtProxy) {
		t.Fatalf("sdktest: the manifest of a proxy plugin lists the extension point %q", sdk.ExtProxy)
	}
	core := NewCore(t, Options{Manifest: m})
	stop := tg.Start(t, core.Dir())
	t.Cleanup(func() {
		if stop != nil {
			stop()
		}
	})
	f := &pfx{t: t, core: core, limits: defaultLimits(), skip: tg.Skip, ctlFn: tg.Control}
	f.daemon = newBackend(t, "daemon", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := core.WaitHello(ctx); err != nil {
		t.Fatalf("the plugin did not say hello: %v", err)
	}
	for ctx.Err() == nil {
		if err := core.Health(ctx); err == nil {
			return f
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the plugin did not answer health: %v", ctx.Err())
	return nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// --- tables ---

func (f *pfx) tlsHost(name string, redirect, hsts bool) sdk.ProxyHost {
	return sdk.ProxyHost{Host: name, TLS: "on", Certificate: f.core.IssueCertificate(name), RedirectHTTPS: redirect, HSTS: hsts}
}

func plainHost(name string) sdk.ProxyHost { return sdk.ProxyHost{Host: name, TLS: "off"} }

func rt(id, host, path string, bs ...*backend) sdk.ProxyRoute {
	r := sdk.ProxyRoute{
		ID: id, Host: host, Path: path, Backends: []sdk.ProxyBackend{},
		MaxBodyBytes: 32 << 20, ResponseTimeoutSeconds: 30, AllowPlainHTTP: true,
		SecurityHeaders: sdk.HeadersDefault,
	}
	for _, b := range bs {
		r.Backends = append(r.Backends, sdk.ProxyBackend{Addr: b.addr, Weight: 1})
	}
	return r
}

func daemonRt(id, host, path, key string) sdk.ProxyRoute {
	r := rt(id, host, path)
	r.ToDaemon = key
	return r
}

func (f *pfx) table(hosts []sdk.ProxyHost, routes ...sdk.ProxyRoute) sdk.ProxyTable {
	// Every host of a route is a host of the table; one not listed is plain.
	hosts = append([]sdk.ProxyHost{}, hosts...)
	for _, r := range routes {
		known := false
		for _, h := range hosts {
			known = known || h.Host == r.Host
		}
		if !known {
			hosts = append(hosts, plainHost(r.Host))
		}
	}
	return sdk.ProxyTable{
		DaemonBackend: f.daemon.addr, Limits: f.limits, Hosts: hosts, Routes: routes,
		Policy: sdk.ProxyPolicy{AllowedSources: []string{}}, StripHeaders: defaultStrip,
	}
}

// apply sends the table and fails the case when the plugin answers an error
// or another generation. The first apply waits until the proxy answers.
func (f *pfx) apply(t sdk.ProxyTable) sdk.ProxyTable {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sdk.ApplyDeadline+5*time.Second)
	defer cancel()
	out, err := f.core.ProxyApply(ctx, t)
	if err != nil {
		f.t.Fatalf("apply failed: %v", err)
	}
	f.core.mu.Lock()
	gen := f.core.px.gen
	f.core.mu.Unlock()
	if t.Generation == 0 && out.Generation != gen {
		f.t.Fatalf("apply answered generation %d, want %d", out.Generation, gen)
	}
	if !f.served {
		f.waitServing()
		f.served = true
	}
	t.Generation = out.Generation
	return t
}

// waitServing waits until the HTTP listener answers a request.
func (f *pfx) waitServing() {
	f.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := f.raw(false, "", "GET / HTTP/1.1\r\nHost: probe.invalid\r\nConnection: close\r\n\r\n"); st != 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatalf("the proxy does not answer on the handed-over HTTP listener 20 s after the first apply (handoffs: %d)", f.core.ListenerHandoffs())
}

// --- backends ---

type seen struct {
	Method, Host, Path, Query, Proto string
	Header                           http.Header
	Remote                           string
}

type backend struct {
	name string
	addr string
	ln   net.Listener
	mu   sync.Mutex
	reqs []seen
	h    http.HandlerFunc
}

// newBackend starts a backend on the loopback address. h may be nil: the
// default answers 200 with the backend's name. A WebSocket upgrade is
// answered with 101 and echoed.
func newBackend(t testing.TB, name string, h http.HandlerFunc) *backend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sdktest: listen: %v", err)
	}
	b := &backend{name: name, addr: ln.Addr().String(), ln: ln, h: h}
	srv := &http.Server{Handler: http.HandlerFunc(b.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return b
}

func (b *backend) serve(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.reqs = append(b.reqs, seen{
		Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery, Proto: r.Proto,
		Header: r.Header.Clone(), Remote: r.RemoteAddr,
	})
	b.mu.Unlock()
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// RFC 6455 section 4.2.2: a proxy that checks the handshake (HAProxy
		// does) rejects a 101 without the matching accept value.
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
		return
	}
	if b.h != nil {
		b.h(w, r)
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_, _ = io.WriteString(w, b.name)
}

func (b *backend) seen() []seen {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]seen(nil), b.reqs...)
}

func (b *backend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.reqs)
}

func (b *backend) last() seen {
	s := b.seen()
	if len(s) == 0 {
		return seen{Header: http.Header{}}
	}
	return s[len(s)-1]
}

// --- visitors ---

type answer struct {
	*http.Response
	Body []byte
}

func (f *pfx) client(h2 bool) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasSuffix(addr, ":443") {
				return d.DialContext(ctx, "tcp", f.core.HTTPSAddr())
			}
			return d.DialContext(ctx, "tcp", f.core.HTTPAddr())
		},
		TLSClientConfig:   &tls.Config{RootCAs: f.core.CAPool()},
		ForceAttemptHTTP2: h2,
		DisableKeepAlives: !h2,
	}
	f.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport:     tr,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// do sends a request as a visitor. scheme is "http" or "https"; the Host
// header is host unless hdr has a "Host" key.
func (f *pfx) do(c *http.Client, method, scheme, host, path string, hdr http.Header, body io.Reader) (*answer, error) {
	req, err := http.NewRequest(method, scheme+"://"+host+path, body)
	if err != nil {
		f.t.Fatalf("sdktest: request: %v", err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v[0]
			continue
		}
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return &answer{Response: resp, Body: data}, nil
}

// get is a GET over HTTP/1.1 that must get an answer.
func (f *pfx) get(scheme, host, path string, hdr http.Header) *answer {
	f.t.Helper()
	a, err := f.do(f.client(false), "GET", scheme, host, path, hdr, nil)
	if err != nil {
		f.t.Fatalf("GET %s://%s%s: %v", scheme, host, path, err)
	}
	return a
}

// dialRaw opens a connection to the HTTP or the HTTPS listener; with TLS it
// completes the handshake with this SNI (HTTP/1.1 only).
func (f *pfx) dialRaw(useTLS bool, sni string) (net.Conn, error) {
	addr := f.core.HTTPAddr()
	if useTLS {
		addr = f.core.HTTPSAddr()
	}
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if !useTLS {
		return c, nil
	}
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: f.core.CAPool(), NextProtos: []string{"http/1.1"}})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// raw sends the bytes as they are and reads the answer until the proxy closes
// the connection (use "Connection: close"), at most 8 seconds. It returns the
// status of the first answer (0: none) and everything received.
func (f *pfx) raw(useTLS bool, sni, payload string) (int, string) {
	return f.rawFor(8*time.Second, useTLS, sni, payload)
}

// rawFor is raw with another time limit, for answers the proxy may leave
// open (an upgrade request has no "Connection: close").
func (f *pfx) rawFor(d time.Duration, useTLS bool, sni, payload string) (int, string) {
	c, err := f.dialRaw(useTLS, sni)
	if err != nil {
		return 0, ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(d))
	_, _ = io.WriteString(c, payload)
	data, _ := io.ReadAll(io.LimitReader(c, 1<<20))
	return rawStatus(string(data)), string(data)
}

func rawStatus(raw string) int {
	var st int
	if _, err := fmt.Sscanf(raw, "HTTP/1.1 %d", &st); err != nil {
		if _, err := fmt.Sscanf(raw, "HTTP/1.0 %d", &st); err != nil {
			return 0
		}
	}
	return st
}

// parse reads the first answer of a raw exchange.
func parseRaw(raw string) *http.Response {
	r, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		return nil
	}
	r.Body.Close()
	return r
}

// handshake does a TLS handshake without verifying and reports the leaf
// certificate's serial number, or the error.
func (f *pfx) handshake(sni string, minV, maxV uint16) (serial string, version uint16, err error) {
	c, err := net.DialTimeout("tcp", f.core.HTTPSAddr(), 5*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV}
	tc := tls.Client(c, cfg)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		return "", 0, err
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return "", st.Version, errors.New("no certificate")
	}
	return st.PeerCertificates[0].SerialNumber.String(), st.Version, nil
}

// openWS opens a WebSocket-style upgrade through the proxy and returns the
// connection; the backend's default handler echoes what is written.
func (f *pfx) openWS(useTLS bool, host, path string) (net.Conn, *bufio.Reader) {
	f.t.Helper()
	c, err := f.dialRaw(useTLS, host)
	if err != nil {
		f.t.Fatalf("websocket: %v", err)
	}
	f.t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", path, host)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		f.t.Fatalf("websocket: no answer: %v", err)
	}
	if resp.StatusCode != 101 {
		f.t.Fatalf("websocket upgrade answered %d, want 101", resp.StatusCode)
	}
	return c, br
}

func echo(c net.Conn, br *bufio.Reader, msg string) error {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		return err
	}
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != msg {
		return fmt.Errorf("echo %q, want %q", line, msg)
	}
	return nil
}

func waitUntil(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", d, what)
}

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h[kv[i]] = append(h[kv[i]], kv[i+1])
	}
	return h
}
