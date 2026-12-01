//go:build linux

package proxyhaproxy_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Plugin-local tests of the fixes of round 15f-2 (review items of the
// security and QA reviews of the plugins).

// getFrom is get from a chosen IPv4 source address (any 127.x.y.z is local on
// Linux): the lock and the rate key on the peer.
func (g *lrig) getFrom(src, path string, hdr ...string) (int, string) {
	g.t.Helper()
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 10 * time.Second}
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp4", addr)
		}}}
	defer c.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "http://"+g.core.HTTPAddr()+path, nil)
	req.Host = "l.test"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// waitWindow sleeps into the start of the next 60 s window of the lock when
// fewer than secs seconds of this one are left.
func waitWindow(t *testing.T, secs int) {
	t.Helper()
	if left := 60 - int(time.Now().Unix()%60); left < secs {
		time.Sleep(time.Duration(left)*time.Second + 500*time.Millisecond)
	}
}

// holdBackend is a backend that answers only when release is closed; the
// channel is closed at the end of the test whatever happened (a failing run
// must not leave a handler that holds the server's Close).
func holdBackend(t *testing.T) (addr string, hits *atomic.Int64, release func()) {
	t.Helper()
	ch := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(ch) }) }
	addr, hits = backendOK(t, "held", func(w http.ResponseWriter, r *http.Request) {
		<-ch
		_, _ = io.WriteString(w, "held")
	})
	t.Cleanup(release) // runs before the server's Close (cleanups run last in, first out)
	return addr, hits, release
}

// TestFixLockSurvivesUncountedVisitors (sec M1, qa M1): a locked client stays
// locked in its window while thousands of other clients visit the route
// without credentials (they are not counted, so they must not take an entry of
// the lock's table and push the locked one out).
func TestFixLockSurvivesUncountedVisitors(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rec := record("a-0123456789abcdef", key, "alice", "right-password")
	pw := route("r-pw", "/pw", addr)
	pw.Auth = rec.ID
	g.apply(g.table([]sdk.ProxyAuthRecord{rec}, route("r-root", "/", addr), pw))
	waitWindow(t, 35)
	const locked = "127.0.1.1"
	for i := 0; i < 10; i++ {
		if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "wrong")); code != 401 {
			t.Fatalf("wrong password %d answers %d, want 401", i, code)
		}
	}
	if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "right-password")); code != 429 {
		t.Fatalf("the locked client's right password answers %d, want 429", code)
	}
	// 9,000 other clients, one request each, no Authorization: all 401 and none counted
	var bad atomic.Int64
	var wg sync.WaitGroup
	work := make(chan int)
	for w := 0; w < 32; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				src := fmt.Sprintf("127.2.%d.%d", i/250, 1+i%250)
				if code, _ := g.getFrom(src, "/pw"); code != 401 {
					bad.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 9000; i++ {
		work <- i
	}
	close(work)
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d of the 9,000 requests without Authorization did not answer 401", n)
	}
	if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "right-password")); code != 429 {
		t.Fatalf("after 9,000 uncounted visitors the locked client's right password answers %d, want 429 (the lock was pushed out)", code)
	}
	if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "wrong")); code != 429 {
		t.Fatalf("after 9,000 uncounted visitors the locked client's wrong password answers %d, want 429", code)
	}
	// a fresh client is not locked
	if code, _ := g.getFrom("127.3.3.3", "/pw", "Authorization", basicOf("alice", "right-password")); code != 200 {
		t.Fatalf("another client's right password answers %d, want 200", code)
	}
}

// raw sends one HTTP/1.1 request as bytes (so nothing is cleaned or fixed by a
// client library) and returns everything the proxy answered until it closed.
func (g *lrig) raw(req string) string {
	g.t.Helper()
	c, err := net.DialTimeout("tcp4", g.core.HTTPAddr(), 5*time.Second)
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, req)
	b, _ := io.ReadAll(c)
	return string(b)
}

// rawStatus is the status code and the body of a raw answer.
func rawStatus(ans string) (int, string) {
	head, body, _ := strings.Cut(ans, "\r\n\r\n")
	f := strings.Fields(head)
	if len(f) < 2 {
		return 0, ans
	}
	n, _ := strconv.Atoi(f[1])
	return n, body
}

const lhost = "Host: l.test\r\nConnection: close\r\n"

// TestFixTwoAuthorizationLinesAre400 (qa S6): two Authorization lines are the
// plugin's plain 400, on any route, and no credential: not counted for the lock.
func TestFixTwoAuthorizationLinesAre400(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rec := record("a-0123456789abcdef", key, "alice", "right-password")
	pw := route("r-pw", "/pw", addr)
	pw.Auth = rec.ID
	g.apply(g.table([]sdk.ProxyAuthRecord{rec}, route("r-root", "/", addr), pw))
	right, wrong := basicOf("alice", "right-password"), basicOf("alice", "wrong")
	for i := 0; i < 12; i++ {
		for _, p := range []string{"/pw", "/"} {
			ans := g.raw("GET " + p + " HTTP/1.1\r\n" + lhost + "Authorization: " + wrong + "\r\nAuthorization: " + right + "\r\n\r\n")
			if code, body := rawStatus(ans); code != 400 || body != "bad request\n" || !strings.Contains(ans, "text/plain") {
				t.Fatalf("two Authorization lines on %s answer %d %q, want the plugin's 400 bad request", p, code, ans)
			}
		}
	}
	if code, _ := g.get("/pw", "Authorization", right); code != 200 {
		t.Fatalf("after 24 doubled requests the right password answers %d, want 200 (a 400 is not counted)", code)
	}
}

// TestFixAddressRefusalBody (qa S7): the 403 of an address rule has the body
// "403 Forbidden", with no newline.
func TestFixAddressRefusalBody(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	deny := route("r-deny", "/deny", addr)
	deny.Deny = []string{"127.0.0.0/8"}
	g.apply(g.table(nil, route("r-root", "/", addr), deny))
	ans := g.raw("GET /deny HTTP/1.1\r\n" + lhost + "\r\n")
	if code, body := rawStatus(ans); code != 403 || body != "403 Forbidden" {
		t.Fatalf("an address refusal answers %d %q, want 403 \"403 Forbidden\"", code, body)
	}
}

// TestFixPasswordNeverOnPlainPortOfATLSHost (sec S2): a route with a password
// on a host with TLS answers 308 to https on port 80 whatever the host's
// redirect flag says; a route without one is served as the host allows.
func TestFixPasswordNeverOnPlainPortOfATLSHost(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rec := record("a-0123456789abcdef", key, "alice", "right-password")
	mk := func(host string) []sdk.ProxyRoute {
		pw := route("r-pw", "/pw", addr)
		pw.Host, pw.Auth = host, rec.ID
		root := route("r-root", "/", addr)
		root.Host = host
		return []sdk.ProxyRoute{root, pw}
	}
	tbl := g.table([]sdk.ProxyAuthRecord{rec}, mk("t.test")...)
	tbl.Hosts = []sdk.ProxyHost{{Host: "t.test", TLS: "on", Certificate: g.core.IssueCertificate("t.test"), RedirectHTTPS: false, Guarded: true, StripBasic: true}}
	g.apply(tbl)
	for _, extra := range []string{"", "Authorization: " + basicOf("alice", "right-password") + "\r\n"} {
		ans := g.raw("GET /pw?x=1 HTTP/1.1\r\nHost: t.test\r\nConnection: close\r\n" + extra + "\r\n")
		if code, _ := rawStatus(ans); code != 308 || !strings.Contains(strings.ToLower(ans), "location: https://t.test/pw?x=1\r\n") {
			t.Fatalf("a password route on port 80 of a TLS host (no redirect flag) answers %q, want 308 to https", ans)
		}
	}
	if code, _ := rawStatus(g.raw("GET / HTTP/1.1\r\nHost: t.test\r\nConnection: close\r\n\r\n")); code != 200 {
		t.Fatalf("a route without a password on the same host answers %d on port 80, want 200 (the host does not redirect)", code)
	}
}

// TestFixGuardedBadRequestHasALine (sec S6): the guard's 400 writes an access
// line with status 400, reason bad_request and the id of the route the cleaned
// path chose.
func TestFixGuardedBadRequestHasALine(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	g.apply(g.table(nil, route("r-root", "/", addr), route("r-admin", "/admin", addr)))
	for _, p := range []string{"//admin", "/admin/.", "/%2fadmin", "/admin;x"} {
		if code, body := rawStatus(g.raw("GET " + p + " HTTP/1.1\r\n" + lhost + "\r\n")); code != 400 {
			t.Fatalf("%s answers %d %q, want 400", p, code, body)
		}
	}
	// the route the cleaned path chose: /admin for the first three, / for the last
	want := map[string]string{"r-admin": "3", "r-root": "1"}
	waitFor(t, 10*time.Second, "the access lines of the four 400s", func() bool {
		for id, n := range want {
			c := 0
			for _, l := range g.core.ProxyLines(id) {
				if l.Status == 400 && l.Reason == sdk.ReasonBadRequest {
					c++
				}
			}
			if strconv.Itoa(c) != n {
				return false
			}
		}
		return true
	})
}

// TestFixTooManySegmentsOnAGuardedHost (sec S7a): more than 512 slashes in the
// path is a 400 on a guarded host (nginx answers so); 512 are routed.
func TestFixTooManySegmentsOnAGuardedHost(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	g.apply(g.table(nil, route("r-root", "/", addr)))
	for _, c := range []struct {
		path string
		want int
	}{
		{"/" + strings.Repeat("a/", 511) + "a", 200}, // 512 slashes
		{"/" + strings.Repeat("a/", 512) + "a", 400}, // 513
		{"/" + strings.Repeat("a/", 513), 400},       // 514, a trailing slash
		{"/" + strings.Repeat("a/", 512), 400},       // 513 and a trailing slash
		{"/" + strings.Repeat("a/", 511), 200},       // 512 slashes, a trailing one
	} {
		if code, _ := rawStatus(g.raw("GET " + c.path + " HTTP/1.1\r\n" + lhost + "\r\n")); code != c.want {
			t.Errorf("%d slashes answer %d, want %d", strings.Count(c.path, "/"), code, c.want)
		}
	}
}

// TestFixBasicInACommaJoinedAuthorizationIsRemoved (sec L3): on a route without
// a password of a host that has one, a Basic credential anywhere in the value
// takes the header off; other schemes alone pass.
func TestFixBasicInACommaJoinedAuthorizationIsRemoved(t *testing.T) {
	g := newLRig(t)
	seen := new(atomic.Value)
	seen.Store("")
	addr, _ := backendOK(t, "a", func(w http.ResponseWriter, r *http.Request) {
		seen.Store(fmt.Sprintf("%q", r.Header.Values("Authorization")))
		_, _ = io.WriteString(w, "ok")
	})
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rec := record("a-0123456789abcdef", key, "alice", "right-password")
	pw := route("r-pw", "/pw", addr)
	pw.Auth = rec.ID
	g.apply(g.table([]sdk.ProxyAuthRecord{rec}, route("r-root", "/", addr), pw))
	for _, c := range []struct{ auth, want string }{
		{"Basic YTpi", `[]`},
		{"Bearer tok, Basic YTpi", `[]`},
		{"Bearer tok,basic YTpi", `[]`},
		{"Digest x=1, BASIC YTpi, Bearer t", `[]`},
		{"Bearer tok", `["Bearer tok"]`},
		{"Bearer basicish", `["Bearer basicish"]`},
	} {
		if code, _ := g.get("/other", "Authorization", c.auth); code != 200 {
			t.Fatalf("%q: answers %d", c.auth, code)
		}
		if got := seen.Load().(string); got != c.want {
			t.Errorf("Authorization %q reaches the backend as %s, want %s", c.auth, got, c.want)
		}
	}
}

// TestFixNoCoreDumps (sec L5): the plugin and the HAProxy it starts have a core
// file size limit of 0, soft and hard.
func TestFixNoCoreDumps(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	g.apply(g.table(nil, route("r-root", "/", addr)))
	pid := g.pluginPID()
	hap := procs(t, pid)
	if len(hap) == 0 {
		t.Fatal("no HAProxy process below the plugin")
	}
	for _, p := range append([]int{pid}, hap...) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", p))
		if err != nil {
			continue
		}
		found := false
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Max core file size") {
				found = true
				if f := strings.Fields(strings.TrimPrefix(l, "Max core file size")); len(f) < 2 || f[0] != "0" || f[1] != "0" {
					t.Errorf("process %d: %q, want soft and hard 0", p, l)
				}
			}
		}
		if !found {
			t.Errorf("process %d: no core file size line in its limits", p)
		}
	}
}

// TestFixZonesFullAreStickyUntilRead (qa S2): a table that refused a tracking
// is named in the next status even when it has room again, once; the status
// after is empty. st_busy is made 8 entries (the test build reads
// PODOS_TEST_SIZE_BUSY), eight limited routes are held, and the ninth is
// refused for want of an entry.
func TestFixZonesFullAreStickyUntilRead(t *testing.T) {
	needHooks(t) // PODOS_TEST_SIZE_BUSY makes a table small: a test build only
	t.Setenv("PODOS_TEST_SIZE_BUSY", "8")
	g := newLRig(t)
	slow, slowHits, release := holdBackend(t)
	var rs []sdk.ProxyRoute
	for i := 0; i < 9; i++ {
		r := route(fmt.Sprintf("r-z%d", i), fmt.Sprintf("/z%d", i), slow)
		r.MaxRequests = &sdk.ProxyInFlight{ID: fmt.Sprintf("r-%016x", 0x2000+i), Requests: 5}
		rs = append(rs, r)
	}
	g.apply(g.table(nil, rs...))
	done := make(chan int, 8)
	for i := 0; i < 8; i++ {
		go func() { c, _ := g.get(fmt.Sprintf("/z%d", i)); done <- c }()
	}
	waitFor(t, 10*time.Second, "eight held requests", func() bool { return slowHits.Load() == 8 })
	if code, body := g.get("/z8"); code != 503 || body != "service busy" {
		t.Fatalf("the ninth limit with the table full of held entries answers %d %q, want 503 busy", code, body)
	}
	release()
	for i := 0; i < 8; i++ {
		if c := <-done; c != 200 {
			t.Fatalf("a held request answered %d, want 200", c)
		}
	}
	// the fill has passed: the idle entries are gone, the table has room again
	waitFor(t, 10*time.Second, "the table to be cleared", func() bool {
		g.runtime("clear table st_busy")
		return strings.Contains(head(g.runtime("show table st_busy data.gpc0 gt 999999999999"), 1), "used:0")
	})
	st := g.status()
	if !slices.Equal(st.ZonesFull, []string{"busy"}) {
		t.Errorf("the status after the fill names %v, want [busy] (once)", st.ZonesFull)
	}
	if st.Evictions < 1 {
		t.Errorf("evictions is %d, want at least 1 (the refused request)", st.Evictions)
	}
	if st2 := g.status(); len(st2.ZonesFull) != 0 || st2.Evictions != st.Evictions {
		t.Errorf("the next status names %v with evictions %d, want none and %d", st2.ZonesFull, st2.Evictions, st.Evictions)
	}
}

// TestFixParserBadRequestIsThePluginsText (sec S7b): a request HAProxy's own
// parser refuses (a raw "#" in the target, two Host lines) is answered with the
// plugin's plain 400 text, not HAProxy's HTML page.
func TestFixParserBadRequestIsThePluginsText(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	g.apply(g.table(nil, route("r-root", "/", addr)))
	for name, req := range map[string]string{
		"raw #":      "GET /a#b HTTP/1.1\r\n" + lhost + "\r\n",
		"two Hosts":  "GET / HTTP/1.1\r\nHost: l.test\r\nHost: other.test\r\nConnection: close\r\n\r\n",
		"bad method": "G@T / HTTP/1.1\r\n" + lhost + "\r\n",
		"no version": "GET /\r\n\r\n",
		"abs URI":    "GET http://x.test/ HTTP/1.1\r\n" + lhost + "\r\n",
	} {
		ans := g.raw(req)
		code, body := rawStatus(ans)
		t.Logf("%s: %d %q", name, code, ans)
		if code != 400 || body != "bad request\n" || !strings.Contains(strings.ToLower(ans), "content-type: text/plain") {
			t.Errorf("%s: answers %q, want the plugin's plain 400", name, ans)
		}
	}
}

// h2Frame writes one HTTP/2 frame.
func h2Frame(w io.Writer, typ, flags byte, stream uint32, payload []byte) {
	h := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags,
		byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream)}
	_, _ = w.Write(append(h, payload...))
}

// h2Literal is an HPACK header with a literal name and value, not indexed, no
// Huffman (every length under 127).
func h2Literal(name, value string) []byte {
	return append(append([]byte{0, byte(len(name))}, name...), append([]byte{byte(len(value))}, value...)...)
}

// h2Get sends one request on a cleartext HTTP/2 connection (prior knowledge)
// with the :path as given, byte for byte, and returns what came back for the
// stream: the status of the first HEADERS (HPACK: the static entries 8 to 14 for
// 200 to 500, a literal after them), "RST_STREAM n", "GOAWAY n" or "none".
func (g *lrig) h2Get(path string) string {
	g.t.Helper()
	c, err := net.DialTimeout("tcp4", g.core.HTTPAddr(), 5*time.Second)
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	h2Frame(c, 4, 0, 0, nil) // SETTINGS
	var blk []byte
	blk = append(blk, h2Literal(":method", "GET")...)
	blk = append(blk, h2Literal(":scheme", "http")...)
	blk = append(blk, h2Literal(":authority", "l.test")...)
	blk = append(blk, h2Literal(":path", path)...)
	h2Frame(c, 1, 0x5, 1, blk) // HEADERS, END_STREAM | END_HEADERS
	status := map[byte]string{0x88: "200", 0x89: "204", 0x8c: "400", 0x8d: "404", 0x8e: "500"}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		_ = c.SetReadDeadline(end)
		h := make([]byte, 9)
		if _, err := io.ReadFull(c, h); err != nil {
			return "none"
		}
		n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		p := make([]byte, n)
		if _, err := io.ReadFull(c, p); err != nil {
			return "none"
		}
		switch sid := uint32(h[5]&0x7f)<<24 | uint32(h[6])<<16 | uint32(h[7])<<8 | uint32(h[8]); h[3] {
		case 4:
			if h[4]&1 == 0 {
				h2Frame(c, 4, 1, 0, nil) // ack the server's settings
			}
		case 1:
			if sid == 1 && len(p) > 0 {
				if st, ok := status[p[0]]; ok {
					return "status " + st
				}
				return fmt.Sprintf("HEADERS first byte %#x", p[0])
			}
		case 3:
			return fmt.Sprintf("RST_STREAM %d", uint32(p[0])<<24|uint32(p[1])<<16|uint32(p[2])<<8|uint32(p[3]))
		case 7:
			return fmt.Sprintf("GOAWAY %d", uint32(p[4])<<24|uint32(p[5])<<16|uint32(p[6])<<8|uint32(p[7]))
		}
	}
	return "none"
}

// TestFixHTTP2RawHashInPath (sec S7c): what a raw "#" in the :path of an HTTP/2
// request gets (cleartext, prior knowledge, a hand-written frame writer: no
// client library cuts the "#" off). Found on 3.4.8: the stream is reset with
// PROTOCOL_ERROR; it must never reach a backend.
func TestFixHTTP2RawHashInPath(t *testing.T) {
	g := newLRig(t)
	addr, hits := backendOK(t, "a", nil)
	g.apply(g.table(nil, route("r-root", "/", addr), route("r-admin", "/admin", addr)))
	if got := g.h2Get("/ok"); got != "status 200" {
		t.Fatalf("a plain HTTP/2 request answers %q, want status 200", got)
	}
	before := hits.Load()
	for _, path := range []string{"/a#b", "/admin#x", "/a?q=1#f", "/#"} {
		got := g.h2Get(path)
		t.Logf("%q: %s", path, got)
		// HAProxy resets the stream (PROTOCOL_ERROR) before any rule runs: closed.
		if got != "RST_STREAM 1" && got != "status 400" {
			t.Errorf("%q answers %q, want a reset stream or status 400", path, got)
		}
	}
	if n := hits.Load() - before; n != 0 {
		t.Errorf("%d requests with a raw # reached the backend", n)
	}
}
