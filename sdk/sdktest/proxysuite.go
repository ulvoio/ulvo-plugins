package sdktest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// RunProxyConformance runs the conformance suite of the proxy extension
// point (PROTOCOL.md, section 14) against the real plugin. Each case starts
// a fresh plugin process, a fresh fake core and its own backends, and makes
// real HTTP and HTTPS requests to the sockets the fake core hands over.
func RunProxyConformance(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyConformanceCases)
	t.Run("traffic", func(t *testing.T) { RunProxyTraffic(t, tg) })
	t.Run("access", func(t *testing.T) { RunProxyAccess(t, tg) })
	t.Run("rules", func(t *testing.T) { RunProxyRules(t, tg) })
	t.Run("rules2", func(t *testing.T) { RunProxyRules2(t, tg) })
	t.Run("rules3", func(t *testing.T) { RunProxyRules3(t, tg) })
	t.Run("weights", func(t *testing.T) { RunProxyWeights(t, tg) })
	t.Run("fixhap", func(t *testing.T) { runProxyCases(t, tg, proxyFixHapCases) })
	t.Run("edge", func(t *testing.T) { RunProxyEdge(t, tg) })
	t.Run("lock", func(t *testing.T) { RunProxyLock(t, tg) })
	t.Run("console", func(t *testing.T) { RunProxyConsole(t, tg) })
	t.Run("wake", func(t *testing.T) { RunProxyWake(t, tg) })
}

// ProxyConformanceCases lists the names of the cases of RunProxyConformance.
func ProxyConformanceCases() []string { return caseNames(proxyConformanceCases) }

var proxyConformanceCases = []pcase{
	{"hello_and_status", caseHelloAndStatus},
	{"apply_rules", caseApplyRules},
	{"routing_by_host_and_longest_path", caseRouting},
	{"unknown_host_404", caseUnknownHost},
	{"to_daemon_headers", caseToDaemon},
	{"visitor_ulvo_header_400", caseVisitorUlvo},
	{"strip_headers_and_forwarded_for", caseStripHeaders},
	{"request_id", caseRequestID},
	{"only_websocket_upgrades", caseOnlyWebSocket},
	{"round_robin_and_next_on_refused_dial", caseRoundRobin},
	{"dead_backend_mid_body_one_request", caseDeadMidBody},
	{"third_dial_never_after_a_taken_request", caseThirdDialNotDelivered},
	{"third_dial_never_after_a_closed_request", caseThirdDialNotDeliveredClose},
	{"idle_websocket_outlives_response_timeout", caseIdleWebSocketOutlivesTimeout},
	{"refused_requests_have_request_lines", caseRefusedRequestsHaveLines},
	{"body_limit_413", caseBodyLimit},
	{"body_limit_at_mebibyte_sizes", caseBodyLimitMiB},
	{"redirect_https_308_flagged_hosts_only", caseRedirect},
	{"tls_off_host_absent_on_443", caseTLSOff},
	{"unknown_sni_no_certificate", caseUnknownSNI},
	{"sni_host_mismatch_421", caseSNIMismatch},
	{"certificate_replaced_under_load", caseCertReplaced},
	{"hundred_applies_websocket_alive", caseHundredApplies},
	{"request_lines", caseRequestLines},
	{"in_flight_gauges_return_to_zero", caseGauges},
	{"security_headers_default", caseHeadersDefault},
	{"security_headers_strict", caseHeadersStrict},
	{"security_headers_off", caseHeadersOff},
	{"security_headers_application_value_wins", caseHeadersAppWins},
	{"rules_raw_fragment_400", caseRawFragment400},
	{"rules_table_change_never_opens", caseTableChangeNeverOpens},
	{"rules_long_path_bounded", caseLongPathBounded},
	{"rules_backend_accel_headers_ignored", caseBackendAccelHeadersIgnored},
	{"rules_query_high_bytes_survive", caseQueryHighBytes},
	{"rules_default_header_sent_once", caseDefaultHeaderOnce},
	{"server_and_powered_by_removed", caseServerRemoved},
	{"head_within_limit_accepted", caseHeadWithinLimit},
}

func caseHelloAndStatus(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	tbl := f.apply(f.table(nil, rt("r-1", "app.example.com", "/", b)))
	hs := f.core.Hellos()
	if len(hs) != 1 || len(hs[0].Protocols) != 1 || hs[0].Protocols[0] != sdk.ProtocolVersion ||
		len(hs[0].ExtensionPoints) != 1 || hs[0].ExtensionPoints[0] != sdk.ExtProxy {
		t.Fatalf("hello must say protocols [0.4] and extension_points [proxy], got %+v", hs)
	}
	if f.core.ListenerHandoffs() < 1 {
		t.Fatalf("the plugin never asked for the listeners")
	}
	st, err := f.core.ProxyStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Running || st.Generation != tbl.Generation || st.Software == "" || st.SoftwareVersion == "" || st.Routes != 1 || st.Backends != 1 {
		t.Fatalf("status does not describe the table in force (generation %d, 1 route, 1 backend): %+v", tbl.Generation, st)
	}
}

func caseApplyRules(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	tbl := f.table(nil, rt("r-1", "app.example.com", "/", b))
	ctx := context.Background()
	// A table without operation_id is refused.
	body := `{"generation": 5, "daemon_backend": "` + f.daemon.addr + `", "hosts": [], "routes": []}`
	raw, err := f.core.Raw(ctx, "POST", sdk.HookApply, nil, []byte(body))
	if err != nil || raw.Status != 400 {
		t.Fatalf("apply without operation_id: want 400, got %v %v", raw, err)
	}
	// The same operation twice gives the same answer.
	tbl.OperationID, tbl.Generation = "same-op", 7
	a1, err1 := f.core.ProxyApply(ctx, tbl)
	a2, err2 := f.core.ProxyApply(ctx, tbl)
	if err1 != nil || err2 != nil || a1.Generation != 7 || a2.Generation != 7 {
		t.Fatalf("a repeated apply must succeed with the same generation: %v %v %v %v", a1, a2, err1, err2)
	}
	f.waitServing()
	if got := f.get("http", "app.example.com", "/", nil); got.StatusCode != 200 {
		t.Fatalf("route not served after apply: %d", got.StatusCode)
	}
}

func caseRouting(t *testing.T, f *pfx) {
	root, api, v2, other := newBackend(t, "root", nil), newBackend(t, "api", nil), newBackend(t, "v2", nil), newBackend(t, "other", nil)
	hosts := []sdk.ProxyHost{f.tlsHost("app.example.com", false, false), f.tlsHost("other.example.com", false, false)}
	f.apply(f.table(hosts,
		rt("r-root", "app.example.com", "/", root),
		rt("r-api", "app.example.com", "/api/", api),
		rt("r-v2", "app.example.com", "/api/v2/", v2),
		rt("r-other", "other.example.com", "/", other)))
	for _, scheme := range []string{"http", "https"} {
		for _, c := range []struct{ host, path, want string }{
			{"app.example.com", "/", "root"}, {"app.example.com", "/x/y", "root"},
			{"app.example.com", "/api/x", "api"}, {"app.example.com", "/api/v2/x", "v2"},
			{"app.example.com", "/apix", "root"}, {"other.example.com", "/api/x", "other"},
		} {
			a := f.get(scheme, c.host, c.path, nil)
			if a.StatusCode != 200 || string(a.Body) != c.want {
				t.Errorf("%s://%s%s: got %d %q, want 200 %q", scheme, c.host, c.path, a.StatusCode, a.Body, c.want)
			}
		}
	}
}

func caseUnknownHost(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-1", "app.example.com", "/", b)))
	a := f.get("http", "nope.example.com", "/", nil)
	if a.StatusCode != 404 {
		t.Fatalf("unknown host: want 404, got %d", a.StatusCode)
	}
	if b.count() != 0 || f.daemon.count() != 0 {
		t.Fatalf("an unknown host reached a backend")
	}
}

func caseToDaemon(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)},
		daemonRt("r-d", "app.example.com", "/_d/", sdk.DaemonServer),
		daemonRt("r-r", "app.example.com", "/_r/", sdk.DaemonRegistry),
		rt("r-s", "app.example.com", "/", svc)))
	for _, scheme := range []string{"http", "https"} {
		before := f.daemon.count()
		a := f.get(scheme, "app.example.com", "/_d/x", hdr("X-Request-Id", "forged"))
		if a.StatusCode != 200 || f.daemon.count() != before+1 {
			t.Fatalf("%s: to_daemon route did not arrive at the daemon backend (status %d)", scheme, a.StatusCode)
		}
		h := f.daemon.last().Header
		if h.Get("Ulvo-Route") != "server" || h.Get("Ulvo-Client") != "127.0.0.1" ||
			h.Get("Ulvo-Scheme") != scheme || h.Get("Ulvo-Request-Id") == "" {
			t.Errorf("%s: daemon backend headers: Ulvo-Route=%q Ulvo-Client=%q Ulvo-Scheme=%q Ulvo-Request-Id=%q",
				scheme, h.Get("Ulvo-Route"), h.Get("Ulvo-Client"), h.Get("Ulvo-Scheme"), h.Get("Ulvo-Request-Id"))
		}
		f.get(scheme, "app.example.com", "/_r/x", nil)
		if got := f.daemon.last().Header.Get("Ulvo-Route"); got != "registry" {
			t.Errorf("%s: second key: Ulvo-Route=%q, want registry", scheme, got)
		}
		f.get(scheme, "app.example.com", "/x", nil)
		for k := range svc.last().Header {
			if strings.HasPrefix(strings.ToLower(k), "ulvo-") {
				t.Errorf("%s: a service backend got the header %s", scheme, k)
			}
		}
	}
}

func caseVisitorUlvo(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)},
		daemonRt("r-d", "app.example.com", "/_d/", sdk.DaemonServer),
		rt("r-s", "app.example.com", "/", svc)))
	names := []string{"Ulvo-Anything", "ULVO-ROUTE", "ulvo-client", "uLvO-Scheme", "Ulvo-Request-Id", "Ulvo-Route"}
	for _, path := range []string{"/", "/_d/"} {
		for _, n := range names {
			for _, tls := range []bool{false, true} {
				payload := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: app.example.com\r\n%s: x\r\nConnection: close\r\n\r\n", path, n)
				if st, _ := f.raw(tls, "app.example.com", payload); st != 400 {
					t.Errorf("HTTP/1.1 (tls=%v) %s on %s: want 400, got %d", tls, n, path, st)
				}
			}
			a, err := f.do(f.client(true), "GET", "https", "app.example.com", path, hdr(n, "x"), nil)
			if err != nil {
				t.Errorf("HTTP/2 %s: %v", n, err)
			} else if a.ProtoMajor != 2 {
				t.Errorf("HTTP/2 was not negotiated (got %s): the proxy must offer h2 on 443", a.Proto)
			} else if a.StatusCode != 400 {
				t.Errorf("HTTP/2 %s on %s: want 400, got %d", n, path, a.StatusCode)
			}
		}
	}
	if svc.count() != 0 || f.daemon.count() != 0 {
		t.Fatalf("a request with an Ulvo-* header reached a backend (service %d, daemon %d)", svc.count(), f.daemon.count())
	}
}

func caseStripHeaders(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	tbl := f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-s", "app.example.com", "/", svc)))
	for _, scheme := range []string{"http", "https"} {
		h := http.Header{}
		for _, n := range tbl.StripHeaders {
			h[http.CanonicalHeaderKey(n)] = []string{"evil-" + n}
		}
		h["X-Forwarded-For"] = []string{"evil-a, evil-b"}
		h["X_Forwarded_For"] = []string{"evil-underscore"}
		h["X-Test_Header"] = []string{"evil-underscore2"}
		a := f.get(scheme, "app.example.com", "/p", h)
		if a.StatusCode != 200 && a.StatusCode != 400 {
			t.Fatalf("%s: status %d", scheme, a.StatusCode)
		}
		if a.StatusCode == 400 {
			continue // refusing the request is also a way not to forward the names
		}
		got := svc.last().Header
		for k, v := range got {
			if strings.Contains(k, "_") {
				t.Errorf("%s: the backend got the header %q (a name with an underscore)", scheme, k)
			}
			for _, x := range v {
				if strings.Contains(x, "evil") {
					t.Errorf("%s: the backend got %s: %q, a value of the visitor", scheme, k, x)
				}
			}
		}
		for _, n := range tbl.StripHeaders {
			switch n {
			case "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-request-id":
				continue // the proxy sets its own
			}
			if got.Get(n) != "" {
				t.Errorf("%s: %s reached the backend", scheme, n)
			}
		}
		if xs := got.Values("X-Forwarded-For"); len(xs) != 1 || xs[0] != "127.0.0.1" {
			t.Errorf("%s: X-Forwarded-For must be set, not appended: want [127.0.0.1], got %q", scheme, xs)
		}
		if got.Get("X-Forwarded-Proto") != scheme {
			t.Errorf("%s: X-Forwarded-Proto = %q", scheme, got.Get("X-Forwarded-Proto"))
		}
		if got.Get("X-Forwarded-Host") != "app.example.com" {
			t.Errorf("%s: X-Forwarded-Host = %q", scheme, got.Get("X-Forwarded-Host"))
		}
	}
}

func caseRequestID(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	f.apply(f.table(nil, rt("r-s", "app.example.com", "/", svc)))
	f.get("http", "app.example.com", "/", hdr("X-Request-Id", "forged"))
	f.get("http", "app.example.com", "/", nil)
	s := svc.seen()
	if len(s) != 2 {
		t.Fatalf("want 2 requests, got %d", len(s))
	}
	a, b := s[0].Header.Get("X-Request-Id"), s[1].Header.Get("X-Request-Id")
	if a == "" || b == "" || a == "forged" || a == b || len(a) > 128 || len(b) > 128 {
		t.Fatalf("the proxy must set its own X-Request-Id on every request: got %q and %q", a, b)
	}
}

func caseOnlyWebSocket(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-s", "app.example.com", "/", svc)))
	for _, up := range []string{"h2c", "foo", "websocket, h2c"} {
		payload := "GET /x HTTP/1.1\r\nHost: app.example.com\r\nUpgrade: " + up + "\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
		st, _ := f.rawFor(1500*time.Millisecond, false, "", payload)
		if st < 400 || st > 499 {
			t.Errorf("Upgrade: %s: want a 4xx answer, got %d", up, st)
		}
	}
	if svc.count() != 0 {
		t.Fatalf("an upgrade other than WebSocket reached the backend")
	}
	for _, tls := range []bool{false, true} {
		c, br := f.openWS(tls, "app.example.com", "/ws")
		if err := echo(c, br, "hello"); err != nil {
			t.Errorf("websocket (tls=%v) does not carry data: %v", tls, err)
		}
	}
}

func caseRoundRobin(t *testing.T, f *pfx) {
	bs := []*backend{newBackend(t, "b0", nil), newBackend(t, "b1", nil), newBackend(t, "b2", nil)}
	f.apply(f.table(nil, rt("r-rr", "app.example.com", "/", bs...)))
	const n = 30
	for i := 0; i < n; i++ {
		if a := f.get("http", "app.example.com", "/", nil); a.StatusCode != 200 {
			t.Fatalf("status %d", a.StatusCode)
		}
	}
	for i, b := range bs {
		if c := b.count(); c < 6 || c > 14 {
			t.Errorf("backend %d got %d of %d requests; round robin wants about %d", i, c, n, n/3)
		}
	}
	// A refused dial goes to the next backend, on every request.
	dead, ok := newBackend(t, "dead", nil), newBackend(t, "ok", nil)
	deadRoute := rt("r-dead", "dead.example.com", "/", dead, ok)
	_ = dead.ln.Close()
	f.apply(f.table(nil, deadRoute))
	for i := 0; i < 12; i++ {
		a := f.get("http", "dead.example.com", "/", nil)
		if a.StatusCode != 200 || string(a.Body) != "ok" {
			t.Fatalf("request %d with one refused backend: %d %q, want 200 from the live one", i, a.StatusCode, a.Body)
		}
	}
}

// dying is a backend that reads the head and a little of the body, then
// resets the connection.
type dying struct {
	ln   net.Listener
	addr string
	n    atomic.Int32
}

func newDying(t *testing.T) *dying {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &dying{ln: ln, addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "POST ") {
						d.n.Add(1)
					}
					if line == "\r\n" {
						break
					}
				}
				buf := make([]byte, 200)
				_, _ = io.ReadFull(br, buf)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
			}()
		}
	}()
	return d
}

// N6: a backend that dies in the middle of a request body gets exactly one
// request, and the visitor a 502.
func caseDeadMidBody(t *testing.T, f *pfx) {
	d1, d2 := newDying(t), newDying(t)
	r := rt("r-n6", "app.example.com", "/", newBackend(t, "x", nil))
	r.Backends = []sdk.ProxyBackend{{Addr: d1.addr, Weight: 1}, {Addr: d2.addr, Weight: 1}}
	f.apply(f.table(nil, r))
	body := strings.Repeat("a", 3000)
	payload := "POST /up HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n" + body
	st, _ := f.raw(false, "", payload)
	if st != 502 {
		t.Fatalf("the visitor of a request cut by its backend must get 502, got %d", st)
	}
	time.Sleep(700 * time.Millisecond)
	if n := d1.n.Load() + d2.n.Load(); n != 1 {
		t.Fatalf("a backend died in the middle of a body: it must get ONE request, the backends got %d", n)
	}
	// The same for a chunked body.
	chunked := "POST /up HTTP/1.1\r\nHost: app.example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n400\r\n" + strings.Repeat("b", 1024) + "\r\n400\r\n" + strings.Repeat("b", 1024) + "\r\n"
	st, _ = f.raw(false, "", chunked)
	time.Sleep(700 * time.Millisecond)
	if n := d1.n.Load() + d2.n.Load(); n != 2 || st != 502 {
		t.Fatalf("chunked body: want status 502 and one more request in total (2), got status %d and %d requests", st, n)
	}
}

func caseBodyLimit(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	r := rt("r-l", "app.example.com", "/", svc)
	r.MaxBodyBytes = 1024
	f.apply(f.table(nil, r))
	big := strings.Repeat("x", 5000)
	st, _ := f.raw(false, "", "POST /u HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n"+big)
	if st != 413 {
		t.Errorf("Content-Length 5000 over a limit of 1024: want 413, got %d", st)
	}
	if svc.count() != 0 {
		t.Errorf("a body over the limit with Content-Length reached the backend")
	}
	var chunks strings.Builder
	for i := 0; i < 5; i++ {
		chunks.WriteString("3e8\r\n" + strings.Repeat("y", 1000) + "\r\n")
	}
	chunks.WriteString("0\r\n\r\n")
	st, _ = f.raw(false, "", "POST /u HTTP/1.1\r\nHost: app.example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"+chunks.String())
	if st != 413 {
		t.Errorf("a chunked body of 5000 over a limit of 1024: want 413, got %d", st)
	}
	for _, size := range []int{512, 1024} {
		st, _ = f.raw(false, "", fmt.Sprintf("POST /u HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", size, strings.Repeat("z", size)))
		if st != 200 {
			t.Errorf("a body of %d bytes within the limit: want 200, got %d", size, st)
		}
	}
}

func caseRedirect(t *testing.T, f *pfx) {
	a, b := newBackend(t, "a", nil), newBackend(t, "b", nil)
	ra := rt("r-a", "a.example.com", "/", a)
	ra.AllowPlainHTTP = false // a route that allows plain HTTP is served there, not redirected (the core sets the host flag regardless)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("a.example.com", true, true), f.tlsHost("b.example.com", false, false)},
		ra, rt("r-b", "b.example.com", "/", b)))
	for _, m := range []string{"GET", "POST"} {
		resp, err := f.do(f.client(false), m, "http", "a.example.com", "/p?q=1", nil, strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 308 || loc == nil || loc.Scheme != "https" || loc.Hostname() != "a.example.com" || loc.RequestURI() != "/p?q=1" {
			t.Errorf("%s to a flagged host: want 308 to https://a.example.com/p?q=1, got %d %q", m, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if a.count() != 0 {
		t.Errorf("a redirected request reached the backend")
	}
	if got := f.get("http", "b.example.com", "/", nil); got.StatusCode != 200 {
		t.Errorf("a host that is not flagged must be served on HTTP: got %d", got.StatusCode)
	}
	if got := f.get("https", "a.example.com", "/", nil); got.StatusCode != 200 {
		t.Errorf("a flagged host on HTTPS: got %d", got.StatusCode)
	}
}

func caseTLSOff(t *testing.T, f *pfx) {
	a, c := newBackend(t, "a", nil), newBackend(t, "c", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("a.example.com", false, false), plainHost("c.example.com")},
		rt("r-a", "a.example.com", "/", a), rt("r-c", "c.example.com", "/", c)))
	if got := f.get("http", "c.example.com", "/", nil); got.StatusCode != 200 || string(got.Body) != "c" {
		t.Fatalf("a host with TLS off must be served on port 80: %d %q", got.StatusCode, got.Body)
	}
	if _, _, err := f.handshake("c.example.com", 0, 0); err == nil {
		t.Errorf("a host with TLS off got a certificate on 443")
	}
	st, _ := f.raw(true, "a.example.com", "GET / HTTP/1.1\r\nHost: c.example.com\r\nConnection: close\r\n\r\n")
	if st != 404 && st != 421 {
		t.Errorf("a host with TLS off through another host's connection on 443: want 404 or 421, got %d", st)
	}
	if c.count() != 1 {
		t.Errorf("the backend of the TLS-off host got %d requests, want 1 (port 80 only)", c.count())
	}
}

func caseUnknownSNI(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("a.example.com", false, false)}, rt("r-a", "a.example.com", "/", b)))
	if _, _, err := f.handshake("a.example.com", 0, 0); err != nil {
		t.Fatalf("known SNI: %v", err)
	}
	for _, sni := range []string{"unknown.example.com", "", "A.example.com.evil.test"} {
		if serial, _, err := f.handshake(sni, 0, 0); err == nil {
			t.Errorf("SNI %q got a certificate (serial %s): an unknown name must get none", sni, serial)
		}
	}
}

func caseSNIMismatch(t *testing.T, f *pfx) {
	a, b := newBackend(t, "a", nil), newBackend(t, "b", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("a.example.com", false, false), f.tlsHost("b.example.com", false, false)},
		rt("r-a", "a.example.com", "/", a), rt("r-b", "b.example.com", "/", b)))
	st, _ := f.raw(true, "a.example.com", "GET / HTTP/1.1\r\nHost: b.example.com\r\nConnection: close\r\n\r\n")
	if st != 421 {
		t.Errorf("SNI a with Host b: want 421, got %d", st)
	}
	if b.count() != 0 {
		t.Errorf("a request whose SNI and Host differ reached a backend")
	}
	st, _ = f.raw(true, "a.example.com", "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
	if st != 200 {
		t.Errorf("SNI a with Host a: want 200, got %d", st)
	}
}

func caseCertReplaced(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	h1 := f.tlsHost("a.example.com", false, false)
	f.apply(f.table([]sdk.ProxyHost{h1}, rt("r-a", "a.example.com", "/", b)))
	serial1, _, err := f.handshake("a.example.com", 0, 0)
	if err != nil || serial1 != f.core.CertificateSerial(h1.Certificate) {
		t.Fatalf("the first certificate is not the one served (%v, serial %s)", err, serial1)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var total, failed atomic.Int64
	var firstErr atomic.Value
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := f.client(false)
			for {
				select {
				case <-stop:
					return
				default:
				}
				a, err := f.do(c, "GET", "https", "a.example.com", "/", nil, nil)
				total.Add(1)
				if err != nil || a.StatusCode != 200 {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, fmt.Sprintf("%v %v", err, a))
				}
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	h2 := f.tlsHost("a.example.com", false, false)
	f.apply(f.table([]sdk.ProxyHost{h2}, rt("r-a", "a.example.com", "/", b)))
	want := f.core.CertificateSerial(h2.Certificate)
	waitUntil(t, 5*time.Second, "the new certificate to be served", func() bool {
		s, _, err := f.handshake("a.example.com", 0, 0)
		return err == nil && s == want
	})
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	if failed.Load() != 0 || total.Load() < 20 {
		t.Fatalf("%d of %d requests failed while the certificate was replaced (first: %v)", failed.Load(), total.Load(), firstErr.Load())
	}
}

func caseHundredApplies(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	hosts := []sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}
	base := rt("r-a", "app.example.com", "/", b)
	f.apply(f.table(hosts, base))
	c, br := f.openWS(true, "app.example.com", "/ws")
	if err := echo(c, br, "before"); err != nil {
		t.Fatal(err)
	}
	var last sdk.ProxyTable
	for i := 0; i < 100; i++ {
		routes := []sdk.ProxyRoute{base}
		if i%2 == 0 {
			routes = append(routes, rt(fmt.Sprintf("r-x%d", i), "app.example.com", fmt.Sprintf("/x%d/", i), b))
		}
		last = f.apply(f.table(hosts, routes...))
	}
	if err := echo(c, br, "after 100 applies"); err != nil {
		t.Fatalf("the WebSocket did not survive 100 applies: %v", err)
	}
	if a := f.get("https", "app.example.com", "/", nil); a.StatusCode != 200 {
		t.Fatalf("after 100 applies: %d", a.StatusCode)
	}
	if st, err := f.core.ProxyStatus(context.Background()); err != nil || st.Generation != last.Generation {
		t.Fatalf("status after 100 applies: generation %d, want %d (%v)", st.Generation, last.Generation, err)
	}
}

func caseRequestLines(t *testing.T, f *pfx) {
	b1, b2 := newBackend(t, "one", nil), newBackend(t, "two", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)},
		rt("r-one", "app.example.com", "/one/", b1), rt("r-two", "app.example.com", "/", b2)))
	for i := 0; i < 10; i++ {
		f.get("https", "app.example.com", "/one/p?secret=abc&n=1", nil)
		f.get("http", "app.example.com", "/p?token=zzz", nil)
	}
	waitUntil(t, 10*time.Second, "20 request lines", func() bool {
		return len(f.core.ProxyLines("r-one")) >= 10 && len(f.core.ProxyLines("r-two")) >= 10
	})
	for _, id := range []string{"r-one", "r-two"} {
		ids := map[string]bool{}
		backend := b1
		path := "/one/p"
		if id == "r-two" {
			backend, path = b2, "/p"
		}
		for _, l := range f.core.ProxyLines(id) {
			ids[l.RequestID] = true
			if l.Method != "GET" || l.Host != "app.example.com" || l.Path != path || l.Status != 200 || l.Client != "127.0.0.1" ||
				l.Backend != backend.addr || l.RequestID == "" || l.Time.IsZero() || l.BytesOut <= 0 || l.DurationMS < 0 {
				t.Errorf("request line of %s is wrong: %+v", id, l)
			}
		}
		seenIDs := map[string]bool{}
		for _, s := range backend.seen() {
			seenIDs[s.Header.Get("X-Request-Id")] = true
		}
		for rid := range ids {
			if !seenIDs[rid] {
				t.Errorf("%s: request_id %q of a line was never seen by the backend as X-Request-Id", id, rid)
			}
		}
	}
	if n := f.core.ProxyDropped(); n != 0 {
		t.Errorf("the core dropped %d lines: unknown route ids", n)
	}
}

func caseGauges(t *testing.T, f *pfx) {
	slow := newBackend(t, "slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		_, _ = io.WriteString(w, "done")
	})
	f.apply(f.table(nil, rt("r-g", "app.example.com", "/", slow)))
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.get("http", "app.example.com", "/", nil)
		}()
	}
	waitUntil(t, 10*time.Second, "a gauge above 0 while 5 requests are held", func() bool {
		for _, g := range f.core.ProxyGauges("r-g") {
			if g > 0 {
				return true
			}
		}
		return false
	})
	wg.Wait()
	waitUntil(t, 10*time.Second, "the in-flight gauge to return to 0", func() bool {
		g := f.core.ProxyGauges("r-g")
		return len(g) > 0 && g[len(g)-1] == 0
	})
}

// --- security headers of section 18a ---

const (
	hstsDefault = "max-age=31536000"
	appServer   = "appsrv/9.9"
)

func headerBackend(t *testing.T, extra http.Header) *backend {
	return newBackend(t, "app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", appServer)
		w.Header().Set("X-Powered-By", "PHP/8.9.9")
		for k, v := range extra {
			w.Header()[k] = v
		}
		_, _ = io.WriteString(w, "app")
	})
}

// headersFixture applies two TLS hosts: h (redirected, HSTS) and p (neither).
func headersFixture(t *testing.T, f *pfx, mode string, b *backend) {
	rh, rp := rt("r-h", "h.example.com", "/", b), rt("r-p", "p.example.com", "/", b)
	rh.SecurityHeaders, rp.SecurityHeaders = mode, mode
	rh.AllowPlainHTTP = false
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("h.example.com", true, true), f.tlsHost("p.example.com", false, false)}, rh, rp))
}

func caseHeadersDefault(t *testing.T, f *pfx) {
	headersFixture(t, f, sdk.HeadersDefault, headerBackend(t, nil))
	check := func(label string, a *answer, wantHSTS bool) {
		h := a.Header
		want := map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin"}
		for k, v := range want {
			if got := h.Values(k); len(got) != 1 || got[0] != v {
				t.Errorf("%s: %s = %q, want %q", label, k, got, v)
			}
		}
		hs := h.Values("Strict-Transport-Security")
		switch {
		case wantHSTS && (len(hs) != 1 || hs[0] != hstsDefault):
			t.Errorf("%s: Strict-Transport-Security = %q, want %q", label, hs, hstsDefault)
		case !wantHSTS && len(hs) != 0:
			t.Errorf("%s: Strict-Transport-Security must not be sent here, got %q", label, hs)
		}
		for _, k := range []string{"Cross-Origin-Opener-Policy", "Permissions-Policy", "Content-Security-Policy"} {
			if h.Get(k) != "" {
				t.Errorf("%s: %s must not be set by default", label, k)
			}
		}
	}
	check("https h (hsts)", f.get("https", "h.example.com", "/", nil), true)
	check("https p (no hsts)", f.get("https", "p.example.com", "/", nil), false)
	check("http p", f.get("http", "p.example.com", "/", nil), false)
	red := f.get("http", "h.example.com", "/", nil)
	if red.StatusCode != 308 || red.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("the redirect of h on HTTP must be 308 without HSTS, got %d %q", red.StatusCode, red.Header.Get("Strict-Transport-Security"))
	}
}

func caseHeadersStrict(t *testing.T, f *pfx) {
	headersFixture(t, f, sdk.HeadersStrict, headerBackend(t, nil))
	h := f.get("https", "h.example.com", "/", nil).Header
	hs := h.Get("Strict-Transport-Security")
	if !strings.Contains(hs, "max-age=31536000") || !strings.Contains(hs, "includeSubDomains") {
		t.Errorf("strict: Strict-Transport-Security = %q", hs)
	}
	if h.Get("Cross-Origin-Opener-Policy") != "same-origin" || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
		t.Errorf("strict: wrong headers: %v", h)
	}
	pp := h.Get("Permissions-Policy")
	for _, f := range []string{"camera=()", "microphone=()", "geolocation=()", "payment=()"} {
		if !strings.Contains(pp, f) {
			t.Errorf("strict: Permissions-Policy %q lacks %s", pp, f)
		}
	}
	if p := f.get("https", "p.example.com", "/", nil).Header; p.Get("Strict-Transport-Security") != "" {
		t.Errorf("strict: a host without hsts got Strict-Transport-Security %q", p.Get("Strict-Transport-Security"))
	}
}

func caseHeadersOff(t *testing.T, f *pfx) {
	headersFixture(t, f, sdk.HeadersOff, headerBackend(t, nil))
	for _, c := range []struct{ scheme, host string }{{"https", "h.example.com"}, {"https", "p.example.com"}, {"http", "p.example.com"}} {
		h := f.get(c.scheme, c.host, "/", nil).Header
		for _, k := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy", "Permissions-Policy"} {
			if h.Get(k) != "" {
				t.Errorf("off: %s://%s got %s: %q", c.scheme, c.host, k, h.Get(k))
			}
		}
	}
}

func caseHeadersAppWins(t *testing.T, f *pfx) {
	own := hdr("X-Frame-Options", "DENY", "Referrer-Policy", "no-referrer", "Strict-Transport-Security", "max-age=60")
	headersFixture(t, f, sdk.HeadersDefault, headerBackend(t, own))
	h := f.get("https", "h.example.com", "/", nil).Header
	for k, v := range own {
		if got := h.Values(k); len(got) != 1 || got[0] != v[0] {
			t.Errorf("the application's own %s must pass unchanged: want [%s], got %q", k, v[0], got)
		}
	}
	if h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("a missing header is filled in next to the application's own: X-Content-Type-Options = %q", h.Get("X-Content-Type-Options"))
	}
	// The same in strict mode: the application's value wins over DENY.
	own2 := hdr("X-Frame-Options", "ALLOW-FROM https://x.example")
	rs := rt("r-s", "s.example.com", "/", headerBackend(t, own2))
	rs.SecurityHeaders = sdk.HeadersStrict
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("s.example.com", false, true)}, rs))
	if got := f.get("https", "s.example.com", "/", nil).Header.Values("X-Frame-Options"); len(got) != 1 || got[0] != "ALLOW-FROM https://x.example" {
		t.Errorf("strict: the application's X-Frame-Options must win, got %q", got)
	}
}

func caseServerRemoved(t *testing.T, f *pfx) {
	for _, mode := range []string{sdk.HeadersDefault, sdk.HeadersStrict} {
		headersFixture(t, f, mode, headerBackend(t, nil))
		for _, c := range []struct{ scheme, host string }{{"https", "h.example.com"}, {"http", "p.example.com"}} {
			h := f.get(c.scheme, c.host, "/", nil).Header
			if h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
				t.Errorf("%s %s://%s: Server=%q X-Powered-By=%q must be removed", mode, c.scheme, c.host, h.Get("Server"), h.Get("X-Powered-By"))
			}
		}
	}
}
