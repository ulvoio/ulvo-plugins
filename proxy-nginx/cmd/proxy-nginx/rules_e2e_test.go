//go:build linux

// The listeners handed to nginx must be plain TCP sockets (Go listens with
// MPTCP by default, which nginx cannot take over).
//
//go:debug multipathtcp=0
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The requests of the shared vectors file that come on port 80, run against
// the real nginx with the real configuration and route.js, and the rules of a
// table changed under a running nginx. The adapter's own process, TLS and the
// SDK's fake core are the conformance suite's (proxy-nginx/conformance_test.go).

func nginxPaths(t *testing.T) (bin, module string) {
	t.Helper()
	bin = env("PODOS_PROXY_BIN", "/usr/sbin/nginx")
	module = env("PODOS_PROXY_JS_MODULE", "/usr/lib/nginx/modules/ngx_http_js_module.so")
	for _, p := range []string{bin, module} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("no %s", p)
		}
	}
	return bin, module
}

type testBackend struct {
	letter string
	srv    *httptest.Server
	mu     sync.Mutex
	uris   []string
	last   http.Header
	hold   chan struct{} // when set, a request waits for it to be closed
}

func newBackend(letter string, hdr map[string]string) *testBackend {
	b := &testBackend{letter: letter}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.uris = append(b.uris, r.RequestURI)
		b.last = r.Header.Clone()
		hold := b.hold
		b.mu.Unlock()
		if hold != nil {
			<-hold
		}
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("ok"))
	}))
	return b
}

func (b *testBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.uris)
}

func (b *testBackend) lastURI() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.uris) == 0 {
		return ""
	}
	return b.uris[len(b.uris)-1]
}

// rigListen is where the rig's sockets are bound.
var rigListen = "[::]:0"

// rigEdge gives the next rig a third socket, the edge listener, on 127.0.0.1.
var rigEdge = false

// rigZone is the size of the routes dictionary of the next rig; "" is the real one.
var rigZone = ""

type rig struct {
	t        *testing.T
	n        *nginx
	p        *proxy
	dir      string
	port     int
	edgePort int // the edge listener's port when rigEdge was set, else 0
	lines    chan map[string]any
	backends map[string]*testBackend
	stop     chan struct{}
}

// newRig starts nginx with the configuration of table's limits on loopback
// sockets and loads table into it.
func newRig(t *testing.T, tbl sdk.ProxyTable, backends map[string]*testBackend) *rig {
	t.Helper()
	bin, module := nginxPaths(t)
	dir, err := os.MkdirTemp("", "pn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "route.js"), routeJS, 0o600); err != nil {
		t.Fatal(err)
	}
	var specs []listenSpec
	var files []*os.File
	port, edgePort := 0, 0
	for i := range 2 + b2i(rigEdge) {
		addr := rigListen
		if i == 2 {
			addr = "127.0.0.1:0"
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		ap := netip.MustParseAddrPort(l.Addr().String())
		if i == 0 {
			port = int(ap.Port())
		}
		if i == 2 {
			edgePort = int(ap.Port())
		}
		f, err := l.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
		specs = append(specs, listenSpec{Addr: ap, TLS: i == 1, Edge: i == 2})
		files = append(files, f)
	}
	cp, err := confFor(dir, module, specs, tbl)
	if err != nil {
		t.Fatal(err)
	}
	cp.RoutesZone = rigZone
	text := cp.text()
	if lvl := os.Getenv("PODOS_TEST_NGINX_LOG"); lvl != "" { // a level for debugging a test
		text = strings.Replace(text, "error_log stderr warn;", "error_log stderr "+lvl+";", 1)
	}
	if err := writeAtomic(filepath.Join(dir, "nginx.conf"), text); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "log.sock")
	pc, err := net.ListenPacket("unixgram", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o666)
	r := &rig{t: t, dir: dir, port: port, edgePort: edgePort, lines: make(chan map[string]any, 4096), backends: backends, stop: make(chan struct{})}
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s := string(buf[:n])
			if i := strings.IndexByte(s, '{'); i >= 0 {
				var m map[string]any
				if json.Unmarshal([]byte(s[i:]), &m) == nil {
					select {
					case r.lines <- m:
					default:
					}
				}
			}
		}
	}()
	r.n = newNginx(bin, dir)
	r.n.files = files
	r.p = &proxy{n: r.n, have: newState(), dir: dir, ls: specs}
	ready := make(chan struct{})
	var once sync.Once
	go r.n.supervise(r.stop, func() {}, func() { once.Do(func() { close(ready) }) }, func(e error) { t.Logf("nginx: %v", e) })
	t.Cleanup(func() {
		close(r.stop)
		r.n.quit()
		_ = pc.Close()
		for _, f := range files {
			_ = f.Close()
		}
	})
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		t.Fatal("nginx did not start")
	}
	r.apply(tbl)
	return r
}

// apply loads a table the way Apply does (without the process handling) and
// returns the answer's refused list and rule_routes.
func (r *rig) apply(tbl sdk.ProxyTable) ([]sdk.ProxyRefusedRoute, int) {
	r.t.Helper()
	split, err := adapter.SplitRulesWith(tbl, features)
	if err != nil {
		r.t.Fatal(err)
	}
	w, ids, held, err := wanted(split.Table)
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := r.p.push(ctx, w, ids, tbl.Generation); err != nil {
		r.t.Fatal(err)
	}
	return append(split.Refused, held...), loadedRuleRoutes(split, held)
}

type reply struct {
	status int
	header http.Header
	line   map[string]any
}

// do sends one request as written and returns the answer and the access line.
func (r *rig) do(method, target, host, peer string, hdr map[string]string, body int) reply {
	r.t.Helper()
	return r.doOn(r.port, method, target, host, peer, hdr, body)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// doOn is do on the socket with the given port (r.edgePort: the edge listener).
func (r *rig) doOn(port int, method, target, host, peer string, hdr map[string]string, body int) reply {
	r.t.Helper()
	for len(r.lines) > 0 {
		<-r.lines
	}
	var d net.Dialer
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	pa := netip.MustParseAddr(peer)
	switch {
	case pa.Is6() && !pa.Is4In6():
		addr = fmt.Sprintf("[::1]:%d", port)
		d.LocalAddr = &net.TCPAddr{IP: pa.AsSlice()}
	default:
		d.LocalAddr = &net.TCPAddr{IP: pa.Unmap().AsSlice()}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		r.t.Fatalf("dial from %s: %v", peer, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, target, host)
	for k, v := range hdr {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	if body > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", body)
	}
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(strings.Repeat("x", body))
	if _, err := c.Write([]byte(b.String())); err != nil {
		r.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		r.t.Fatalf("%s %q: %v", method, target, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	// nginx writes the line of a request it refused itself only when the
	// connection is gone (lingering close): do not wait for it holding ours
	_ = c.Close()
	rp := reply{status: resp.StatusCode, header: resp.Header}
	select {
	case rp.line = <-r.lines:
	case <-time.After(3 * time.Second):
	}
	return rp
}

func vectorTable(t *testing.T, vt pathrule.VectorTable, backends map[string]*testBackend, plain bool) sdk.ProxyTable {
	t.Helper()
	var hosts []sdk.ProxyHost
	for _, h := range vt.Hosts {
		// a host whose TLS is on in the vectors redirects port 80 (the test has no
		// certificate, so the table says TLS off, which is the redirect's own flag)
		hosts = append(hosts, sdk.ProxyHost{Host: h.Host, TLS: "off", Guarded: h.Guarded, StripBasic: h.StripBasic, RedirectHTTPS: h.TLS != "off" && len(vt.Auth) > 0})
	}
	var routes []sdk.ProxyRoute
	for _, vr := range vt.Routes {
		rt := sdk.ProxyRoute{ID: vr.ID, Host: vr.Host, Path: vr.Path, AllowPlainHTTP: vr.AllowPlainHTTP,
			MaxBodyBytes: vr.MaxBodyBytes, ResponseTimeoutSeconds: vr.ResponseTimeoutSeconds, SecurityHeaders: "default",
			Exact: vr.Exact, Rewrite: vr.Rewrite, NoDefaultHeaders: vr.NoDefaultHeaders,
			Allow: vr.Allow, AllowSet: vr.AllowSet, Deny: vr.Deny, Guards: vr.Guards}
		rt.Auth = vr.Auth
		if vr.Backend != "" {
			b := backends[vr.Backend]
			if b == nil {
				t.Fatalf("route %s: no backend %q", vr.ID, vr.Backend)
			}
			rt.Backends = []sdk.ProxyBackend{{Addr: strings.TrimPrefix(b.srv.URL, "http://"), Weight: 1}}
		}
		if a := vr.Answer; a != nil {
			rt.Answer = &sdk.ProxyAnswer{Status: a.Status, Location: a.Location, KeepPath: a.KeepPath}
		}
		if h := vr.ResponseHeaders; h != nil {
			rt.ResponseHeaders = &sdk.ProxyHeaders{Set: h.Set, Add: h.Add, Remove: h.Remove}
		}
		routes = append(routes, rt)
	}
	tbl := testTable(hosts, routes)
	for _, a := range vt.Auth {
		rec := sdk.ProxyAuthRecord{ID: a.ID, Realm: a.Realm, Key: a.Key}
		for _, u := range a.Users {
			rec.Users = append(rec.Users, sdk.ProxyAuthUser{Name: u.Name, Hash: u.Hash})
		}
		tbl.Auth = append(tbl.Auth, rec)
	}
	return tbl
}

// TestVectorsOnPort80 runs every request of the vectors file with scheme http
// through the real nginx.
func TestVectorsOnPort80(t *testing.T) {
	nginxPaths(t)
	v := loadVectors(t)
	backends := map[string]*testBackend{}
	for _, l := range []string{"a", "b", "c", "d", "e", "f"} {
		backends[l] = newBackend(l, nil)
		t.Cleanup(backends[l].srv.Close)
	}
	rigs := map[string]*rig{}
	ran := 0
	for _, q := range v.Requests {
		if q.Scheme != "http" {
			continue
		}
		r := rigs[q.Table]
		if r == nil {
			r = newRig(t, vectorTable(t, v.Tables[q.Table], backends, true), backends)
			rigs[q.Table] = r
		}
		t.Run(q.Name, func(t *testing.T) {
			r.t = t
			before := map[string]int{}
			for l, b := range backends {
				before[l] = b.count()
			}
			rp := r.do(q.Method, q.Raw, q.Host, q.Peer, q.Headers, q.BodyBytes)
			reached := ""
			for l, b := range backends {
				if b.count() > before[l] {
					reached = l
				}
			}
			w := q.Want
			if rp.status != w.Status {
				t.Errorf("status %d, want %d", rp.status, w.Status)
			}
			if reached != w.Backend {
				t.Errorf("backend %q, want %q", reached, w.Backend)
			}
			if reached != "" && backends[reached].lastURI() != w.Upstream {
				t.Errorf("backend saw %q, want %q", backends[reached].lastURI(), w.Upstream)
			}
			id, reason := "", ""
			if rp.line != nil {
				id, _ = rp.line["id"].(string)
				reason, _ = rp.line["n"].(string)
			} else {
				t.Errorf("no access line")
			}
			// The 400 of a guarded host is a request of the route the cleaned
			// path chose (13.12): the shared vectors file says "no route", the
			// sdktest runner resolves the id, and here it is any route with the
			// reason bad_request.
			if w.Status == 400 && w.Route == "" && strings.HasPrefix(q.Name, "guard/") && id != "" {
				w.Route, w.Reason = id, "bad_request"
			}
			if id != w.Route {
				t.Errorf("route %q, want %q", id, w.Route)
			}
			if reason != w.Reason {
				t.Errorf("reason %q, want %q", reason, w.Reason)
			}
			if loc := rp.header.Get("Location"); loc != w.Location {
				t.Errorf("location %q, want %q", loc, w.Location)
			}
			for k, want := range w.Headers {
				if got := rp.header.Values(k); len(got) != 1 || got[0] != want {
					t.Errorf("header %s: %q, want %q", k, got, want)
				}
			}
			for _, k := range w.Absent {
				if got := rp.header.Values(k); len(got) != 0 {
					t.Errorf("header %s is there: %q", k, got)
				}
			}
		})
		ran++
	}
	t.Logf("%d requests of the vectors ran on port 80", ran)
}

// A rule change is a push to the dictionaries: the configuration text does not
// depend on any route, so Apply never signals nginx for it, and the master and
// its worker are the same processes before and after.
func TestRuleChangeNeedsNoReload(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", map[string]string{"X-Frame-Options": "SAMEORIGIN", "X-Keep": "1"})
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	route := func(path string, mod func(*sdk.ProxyRoute)) sdk.ProxyRoute {
		rt := sdk.ProxyRoute{ID: "r" + path, Host: "shop.test", Path: path, AllowPlainHTTP: true, SecurityHeaders: "default",
			Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}}}
		if mod != nil {
			mod(&rt)
		}
		return rt
	}
	host := []sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}
	open := testTable(host, []sdk.ProxyRoute{route("", nil), route("/admin", nil)})
	r := newRig(t, open, map[string]*testBackend{"a": bk})
	master := r.n.pid.Load()
	kids := func() string {
		b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", master, master))
		return string(b)
	}
	workers := kids()

	guarded := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off", Guarded: true}}, []sdk.ProxyRoute{
		route("", nil),
		route("/admin", func(rt *sdk.ProxyRoute) { rt.Allow, rt.AllowSet = []string{"127.0.0.2/32"}, true }),
		route("/old", func(rt *sdk.ProxyRoute) {
			rt.Backends = nil
			rt.Answer = &sdk.ProxyAnswer{Status: 301, Location: "/new", KeepPath: true}
		}),
		route("/h", func(rt *sdk.ProxyRoute) {
			rt.ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{{"X-Frame-Options", "DENY"}, {"X-Set", "a; b # c \" ' \\ %[src] $host ${x}"}},
				Add: [][2]string{{"X-Keep", "2"}}, Remove: []string{"X-Gone"}}
			rt.NoDefaultHeaders = []string{"x-frame-options"}
		}),
	})
	if refused, n := r.apply(guarded); len(refused) != 0 || n != 3 {
		t.Fatalf("refused %v, rule routes %d", refused, n)
	}
	if rp := r.do("GET", "/admin/x", "shop.test", "127.0.0.1", nil, 0); rp.status != 403 || rp.line["n"] != "address" {
		t.Errorf("/admin from a foreign address: %d %v", rp.status, rp.line["n"])
	}
	if rp := r.do("GET", "/admin/x", "shop.test", "127.0.0.2", nil, 0); rp.status != 200 {
		t.Errorf("/admin from an allowed address: %d", rp.status)
	}
	if rp := r.do("GET", "/old/a%20b?q=1", "shop.test", "127.0.0.1", nil, 0); rp.status != 301 || rp.header.Get("Location") != "/new/a%20b?q=1" || rp.line["n"] != "rule" {
		t.Errorf("/old: %d %q %v", rp.status, rp.header.Get("Location"), rp.line["n"])
	}
	rp := r.do("GET", "/h", "shop.test", "127.0.0.1", nil, 0)
	if rp.status != 200 || rp.header.Get("X-Frame-Options") != "DENY" || rp.header.Get("X-Set") != "a; b # c \" ' \\ %[src] $host ${x}" ||
		strings.Join(rp.header.Values("X-Keep"), ",") != "1,2" {
		t.Errorf("/h: %d %v", rp.status, rp.header)
	}
	// the rule is taken away again: the same route, the plain answer
	r.apply(open)
	if rp := r.do("GET", "/admin/x", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("/admin after the rule is gone: %d", rp.status)
	}
	if now := r.n.pid.Load(); now != master || kids() != workers {
		t.Errorf("nginx was restarted or reloaded: master %d -> %d, workers %q -> %q", master, now, workers, kids())
	}
	// the generated configuration is the same for every table
	cp1, _ := confFor(r.dir, "/m.so", r.p.ls, open)
	cp2, _ := confFor(r.dir, "/m.so", r.p.ls, guarded)
	if cp1.text() != cp2.text() {
		t.Error("the configuration depends on the routes")
	}
}

// A rule nginx does not accept closes its route only.
func TestRefusedRuleClosesOnlyItsRoute(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	rt := func(path string) sdk.ProxyRoute {
		return sdk.ProxyRoute{ID: "r" + path, Host: "shop.test", Path: path, AllowPlainHTTP: true,
			Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}}}
	}
	bad := rt("/bad")
	bad.Allow, bad.AllowSet = []string{"203.0.113.9/24"}, true // not in stored form
	tbl := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{rt(""), bad})
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	refused, n := r.apply(tbl)
	if len(refused) != 1 || refused[0].ID != "r/bad" || refused[0].Field != "allow" || n != 0 {
		t.Fatalf("refused %+v, rule routes %d", refused, n)
	}
	if rp := r.do("GET", "/bad/x", "shop.test", "127.0.0.1", nil, 0); rp.status != 503 || rp.line["n"] != "no_backend" {
		t.Errorf("the closed route answered %d %v", rp.status, rp.line["n"])
	}
	if rp := r.do("GET", "/fine", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("the rest of the table: %d", rp.status)
	}
}

// A direct request for one of the proxy's own locations is nginx's 404.
func TestInternalLocationsAreNotReachable(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	rt := sdk.ProxyRoute{ID: "r", Host: "shop.test", Path: "", AllowPlainHTTP: true,
		Backends: []sdk.ProxyBackend{{Addr: strings.TrimPrefix(bk.srv.URL, "http://"), Weight: 1}}}
	r := newRig(t, testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{rt}), map[string]*testBackend{"a": bk})
	for _, p := range []string{"/.podos-act/rule", "/.podos-act/400", "/.podos-act/503", "/.podos-act/308", "/.podos-tier/0_0", "/.podos-act/rule?x=1"} {
		if rp := r.do("GET", p, "shop.test", "127.0.0.1", nil, 0); rp.status != 404 {
			t.Errorf("%s answered %d, want 404", p, rp.status)
		}
	}
	if bk.count() != 0 {
		t.Errorf("a direct request reached the backend")
	}
}

// zoneUse reads GET /zones of the control socket: items, capacity and free
// bytes of the routes dictionary.
func (r *rig) zoneUse() (items, capacity, free int) {
	r.t.Helper()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(r.dir, "ctl.sock"))
	}}}
	resp, err := hc.Get("http://ctl/zones")
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var z map[string]struct{ Items, Capacity, Free int }
	if err := json.NewDecoder(resp.Body).Decode(&z); err != nil {
		r.t.Fatal(err)
	}
	return z["routes"].Items, z["routes"].Capacity, z["routes"].Free
}

// capsTable is a table at every cap of protocol 0.3 that the core lets through
// (4 MiB of rule bytes in rules of 8 KiB, 32 and 32 ranges, 16 header names,
// a redirect of 2,048 bytes, a path of 1,024 bytes), under the prefix p so
// that two of them share no key.
func capsTable(t *testing.T, p string, backend string) sdk.ProxyTable {
	t.Helper()
	const host = "caps.test"
	one := []sdk.ProxyBackend{{Addr: backend}}
	rule := func(id, path string, v int) sdk.ProxyRoute {
		set := map[string]string{}
		var pairs [][2]string
		for n := 0; n < pathrule.MaxHeaderNames; n++ {
			k := fmt.Sprintf("X-H%02d", n)
			set[k] = strings.Repeat("v", v)
			pairs = append(pairs, [2]string{k, set[k]})
		}
		return sdk.ProxyRoute{ID: id, Host: host, Path: path, Backends: one, ResponseHeaders: &sdk.ProxyHeaders{Set: pairs}}
	}
	vlen := 1
	for v := 1; v <= pathrule.MaxHeaderValue; v++ {
		if pathrule.WireBytes(adapter.Fields(rule("x", "/", v))) > pathrule.MaxRuleBytes {
			break
		}
		vlen = v
	}
	each := pathrule.WireBytes(adapter.Fields(rule("x", "/", vlen)))
	var routes []sdk.ProxyRoute
	for i := 0; i < pathrule.MaxTableRuleBytes/each; i++ {
		routes = append(routes, rule(fmt.Sprintf("r-%s-%d", p, i), fmt.Sprintf("/%s%d", p, i), vlen))
	}
	var allow, deny []string
	for i := 0; i < pathrule.MaxRanges; i++ {
		allow = append(allow, fmt.Sprintf("10.%d.0.0/16", i))
		deny = append(deny, fmt.Sprintf("192.168.%d.0/24", i))
	}
	ranges := sdk.ProxyRoute{ID: "r-" + p + "-ranges", Host: host, Path: "/" + p + "ranges", Backends: one, Allow: allow, AllowSet: true, Deny: deny}
	longTo := "https://example.com/" + strings.Repeat("p", pathrule.MaxRedirectBytes-len("https://example.com/"))
	red := sdk.ProxyRoute{ID: "r-" + p + "-red", Host: host, Path: "/" + p + "red", Answer: &sdk.ProxyAnswer{Status: 302, Location: longTo}}
	deep := sdk.ProxyRoute{ID: "r-" + p + "-deep", Host: host, Path: p0(strings.Repeat("/a", pathrule.MaxPathBytes/2), p), Backends: one, Rewrite: "/x"}
	routes = append(routes, ranges, red, deep, sdk.ProxyRoute{ID: "r-" + p + "-0", Host: host, Path: "/", Backends: one})
	for _, r := range routes {
		if ps := pathrule.CheckFields(adapter.Fields(r)); len(ps) > 0 {
			t.Fatalf("the table at the caps holds a rule the shared check refuses (%s): %v", r.ID, ps)
		}
	}
	tbl := testTable([]sdk.ProxyHost{{Host: host, TLS: "off"}}, routes)
	return tbl
}

// p0 puts the prefix in front of the first segment of a path of the same length
// class (the path stays within the cap).
func p0(path, p string) string { return "/" + p + path[len("/"+p):] }

// A table at every cap loads into real nginx, a second one at every cap with no
// key in common replaces it (the push sets the new keys before it deletes the
// old, so both are in the zone for a moment), and what the zone held is
// reported: the margin is the one the zone's size is chosen by.
func TestRoutesZoneAtEveryCap(t *testing.T) {
	be := newBackend("a", nil)
	defer be.srv.Close()
	addr := strings.TrimPrefix(be.srv.URL, "http://")
	a := capsTable(t, "a", addr)
	r := newRig(t, a, map[string]*testBackend{"a": be})
	if _, n := r.apply(a); n != len(a.Routes)-1 {
		t.Fatalf("rule_routes %d of the table at the caps, want %d", n, len(a.Routes)-1)
	}
	itemsA, capacity, freeA := r.zoneUse()
	usedA := capacity - freeA
	t.Logf("table A: %d routes, %d of %d bytes used (%.1f%%)", itemsA, usedA, capacity, 100*float64(usedA)/float64(capacity))
	// the estimate that refuses a table that does not fit (push.go, entryCost)
	// is never under what the zone really held, and not more than twice it
	split, err := adapter.SplitRules(a)
	if err != nil {
		t.Fatal(err)
	}
	wa, _, _, err := wanted(split.Table)
	if err != nil {
		t.Fatal(err)
	}
	est := (&proxy{have: newState()}).addedCost("routes", wa["routes"])
	t.Logf("the estimate of table A: %d bytes (measured %d)", est, usedA)
	if est < usedA || est > 2*usedA {
		t.Errorf("the estimate of the zone use of table A is %d bytes, the zone held %d: it must be at least that and at most twice", est, usedA)
	}
	if got := r.do("GET", "/a0", "caps.test", "127.0.0.1", nil, 0); got.status != 200 || got.header.Get("X-H15") == "" {
		t.Errorf("the first route of the table at the caps: %d", got.status)
	}
	b := capsTable(t, "b", addr)
	b.Generation = 2
	if _, n := r.apply(b); n != len(b.Routes)-1 {
		t.Fatalf("the replacing table at the caps: rule_routes %d", n)
	}
	itemsB, _, freeB := r.zoneUse()
	usedB := capacity - freeB
	t.Logf("table B alone after A was removed: %d routes, %d bytes used", itemsB, usedB)
	// the peak of the replacement is both tables in the zone
	peak := usedA + usedB
	t.Logf("peak of a full replacement: about %d bytes, %.1f%% of the zone", peak, 100*float64(peak)/float64(capacity))
	if got := r.do("GET", fmt.Sprintf("/b%d", len(b.Routes)-5), "caps.test", "127.0.0.1", nil, 0); got.status != 200 {
		t.Errorf("the last route of the replacing table: %d", got.status)
	}
	if got := r.do("GET", "/a0", "caps.test", "127.0.0.1", nil, 0); got.status != 200 || got.header.Get("X-H15") != "" {
		t.Errorf("a route of the old table is still served with its rule: %d", got.status)
	}
	// a margin of a half on top of the peak: the zone is never sized to its brim
	if need := peak + peak/2; need > capacity {
		t.Errorf("the zone of %d bytes is under the peak %d plus a half (%d)", capacity, peak, need)
	}
}
