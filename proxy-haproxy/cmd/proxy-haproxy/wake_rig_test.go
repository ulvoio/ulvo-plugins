//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 11a: the REAL Lua and the REAL rules of wakeRules on a real HAProxy
// (ULVO_PROXY_BIN, default /usr/local/sbin/haproxy; they skip without one),
// against a fake hub that speaks the hub's HTTP contract. The shared
// conformance cases of the wake (sdk/sdktest) are written by the hub track and
// were not run here.

// fakeHub speaks the hub's HTTP contract on a Unix socket. answer decides each
// call; started counts calls, gone counts calls the proxy closed.
type fakeHub struct {
	sock    string
	answer  func(id string, r *http.Request) (status int, hdr map[string]string)
	started atomic.Int32
	gone    atomic.Int32
	parked  atomic.Int32
	peak    atomic.Int32
}

func startFakeHub(t *testing.T, dir string, answer func(string, *http.Request) (int, map[string]string)) *fakeHub {
	t.Helper()
	h := &fakeHub{sock: filepath.Join(dir, adapter.WakeSocket), answer: answer}
	ln, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wake" {
			http.NotFound(w, r)
			return
		}
		h.started.Add(1)
		n := h.parked.Add(1)
		for p := h.peak.Load(); n > p && !h.peak.CompareAndSwap(p, n); p = h.peak.Load() {
		}
		defer h.parked.Add(-1)
		st, hdr := h.answer(r.URL.Query().Get("id"), r)
		if r.Context().Err() != nil {
			h.gone.Add(1)
			return
		}
		for k, v := range hdr {
			w.Header().Set(k, v)
		}
		w.WriteHeader(st)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return h
}

// rigClientTimeout is the rig's `timeout client`; a test may set it before
// startWakeRig (the tests of this package do not run in parallel).
var rigClientTimeout = "10s"

type wakeRig struct {
	t       *testing.T
	port    int
	stderr  *lockedLog
	backend *httptest.Server
	served  atomic.Int32
	dir     string // the rig's layout: the hub's socket goes here
	pid     int
}

// rigGroup: an id that begins "g1-" or "g2-" is of that group.
func rigGroup(id string) string {
	if len(id) > 3 && id[0] == 'g' && id[2] == '-' {
		return id[:2]
	}
	return ""
}

// cli runs a command on the runtime socket and returns the reply.
func (g *wakeRig) cli(cmd string) string {
	g.t.Helper()
	c, err := net.Dial("unix", filepath.Join(g.dir, "rt.sock"))
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "%s\n", cmd)
	b, _ := io.ReadAll(c)
	return string(b)
}

// held is the script's count for a route (`ulvo wake`).
func (g *wakeRig) held(id string) int { return parseWakeHeld(g.cli("ulvo wake"))[id] }

// pss is the process's proportional set size in KiB (Linux smaps_rollup).
func (g *wakeRig) pss() int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", g.pid))
	for _, l := range strings.Split(string(b), "\n") {
		var kb int
		if n, _ := fmt.Sscanf(l, "Pss: %d kB", &kb); n == 1 {
			return kb
		}
	}
	return 0
}

// startWakeRig starts HAProxy with the product's script and the product's wake
// rules (and, with gate, the address rule's), in front of a backend that says
// "app". wake lists the routes of wake.map (id and seconds).
func startWakeRig(t *testing.T, maxmem int, wake map[string]int, withGate bool) *wakeRig {
	t.Helper()
	bin := proxyBin(t)
	dir, err := os.MkdirTemp("", "wk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	l := layout{Dir: dir, Root: dir}
	if err := os.MkdirAll(l.Root+"/m", 0o700); err != nil {
		t.Fatal(err)
	}
	var wm strings.Builder
	for id, s := range wake {
		fmt.Fprintf(&wm, "%s %s\n", id, wakeRecord(s, rigGroup(id)))
	}
	if err := os.WriteFile(l.mapPath("wake"), []byte(wm.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.lua(), []byte(ulvoLua+rigLuaExtra), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &wakeRig{t: t, stderr: &lockedLog{}, dir: dir}
	g.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.served.Add(1)
		if r.Header.Get("X-Slow") != "" { // the trial's yardstick: a request held by the server
			time.Sleep(4 * time.Second)
		}
		io.WriteString(w, "app")
	}))
	t.Cleanup(g.backend.Close)
	g.port = freePort(t)
	var b strings.Builder
	fmt.Fprintf(&b, "global\n    stats socket %s/rt.sock mode 600 level admin\n", dir)
	fmt.Fprintf(&b, "    nbthread 1\n    maxconn 2000\n    tune.lua.maxmem %d\n    tune.lua.bool-sample-conversion normal\n    httpclient.retries 0\n    lua-load %s\n    tune.bufsize 16384\n    tune.maxrewrite 1024\n", maxmem, l.lua())
	fmt.Fprintf(&b, "defaults\n    mode http\n    timeout client %s\n    timeout server 10s\n    timeout connect 5s\n    timeout http-request 10s\n", rigClientTimeout)
	fmt.Fprintf(&b, "frontend f\n    bind 127.0.0.1:%d\n", g.port)
	r := func(s string) { b.WriteString("    " + s + "\n") }
	r(`http-request set-var(txn.id) req.fhdr(x-id)`)
	if withGate {
		r(`http-request set-var(txn.ac) req.fhdr(x-ac) if { req.fhdr(x-ac) -m found }`)
		r(`http-request set-var(txn.pr) src,hex`)
		r(`http-request lua.ulvo_gate if { var(txn.ac) -m found }`)
		r(`http-request return status 503 content-type text/plain string "service unavailable\n" if { var(txn.ac) -m found } !{ var(txn.ok) -m found }`)
	}
	wakeRules(r, l)
	r(`http-after-response set-header X-Reason %[var(txn.n)] if { var(txn.n) -m found }`)
	r(`default_backend be`)
	fmt.Fprintf(&b, "backend be\n    server s1 %s\n", strings.TrimPrefix(g.backend.URL, "http://"))
	cfg := filepath.Join(dir, "h.cfg")
	if err := os.WriteFile(cfg, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-c", "-f", cfg).CombinedOutput(); err != nil || strings.Contains(string(out), "WARNING") {
		t.Fatalf("haproxy -c: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "-db", "-f", cfg)
	cmd.Stderr, cmd.Stdout = g.stderr, g.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	g.pid = cmd.Process.Pid
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port)); err == nil {
			c.Close()
			return g
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("haproxy did not listen")
	return nil
}

type wakeAnswer struct {
	status int
	retry  string
	reason string
	body   string
	took   time.Duration
}

// get makes one request with a fresh connection and reads the answer.
func (g *wakeRig) get(id string, extra ...string) wakeAnswer {
	g.t.Helper()
	start := time.Now()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port))
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Id: %s\r\nConnection: close\r\n%s\r\n", id, strings.Join(extra, ""))
	return readWakeAnswer(g.t, bufio.NewReader(c), start)
}

func readWakeAnswer(t *testing.T, br *bufio.Reader, start time.Time) wakeAnswer {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	a := wakeAnswer{}
	fmt.Sscanf(line, "HTTP/1.1 %d", &a.status)
	n := 0
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" {
			break
		}
		k, v, _ := strings.Cut(h, ":")
		switch strings.ToLower(k) {
		case "x-reason":
			a.reason = strings.TrimSpace(v)
		case "retry-after":
			a.retry = strings.TrimSpace(v)
		case "content-length":
			fmt.Sscanf(strings.TrimSpace(v), "%d", &n)
		}
	}
	body := make([]byte, n)
	_, _ = io.ReadFull(br, body)
	a.body, a.took = string(body), time.Since(start)
	return a
}

func hubOK(delay time.Duration) func(string, *http.Request) (int, map[string]string) {
	return func(id string, r *http.Request) (int, map[string]string) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
		}
		// never used by the proxy: a wrong address must change nothing (R5)
		return 200, map[string]string{adapter.HeaderBackend: "192.0.2.1:9"}
	}
}

// The held request: the visitor waits for the hub, then the request goes on to
// the server of the backend and is answered by it.
func TestWakeHoldsThenServes(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 5}, false)
	hub := startFakeHub(t, g.dir, hubOK(700*time.Millisecond))
	a := g.get("w1")
	if a.status != 200 || a.body != "app" || a.took < 600*time.Millisecond {
		t.Errorf("held request: %+v", a)
	}
	if hub.started.Load() != 1 || g.served.Load() != 1 {
		t.Errorf("hub calls %d, backend requests %d", hub.started.Load(), g.served.Load())
	}
	// a route that is not in the map never calls the hub
	if a := g.get("plain"); a.status != 200 || hub.started.Load() != 1 {
		t.Errorf("plain route: %+v, hub calls %d", a, hub.started.Load())
	}
}

// A no from the hub, a hub that is not there, an answer that is no answer, and a
// call that never ends: all of them are the same 503 with Retry-After, and the
// reason is the one the hub named (wake_refused when it named none).
func TestWakeFailsClosed(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 1}, false)
	// no hub yet: the socket is not there
	if a := g.get("w1"); a.status != 503 || a.retry != "5" || a.body != "service unavailable\n" || a.reason != sdk.ReasonWakeRefused {
		t.Errorf("no hub: %+v", a)
	}
	var mode atomic.Value
	mode.Store("refused")
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		switch mode.Load() {
		case "refused":
			return 503, map[string]string{adapter.HeaderReason: sdk.ReasonWakeRefused}
		case "timeout":
			return 503, map[string]string{adapter.HeaderReason: sdk.ReasonWakeTimeout}
		case "busy":
			return 503, map[string]string{adapter.HeaderReason: sdk.ReasonBusy}
		case "unknown":
			return 503, map[string]string{adapter.HeaderReason: "something else"}
		case "500":
			return 500, nil
		case "404":
			return 404, nil
		case "slow": // longer than wake_seconds + 3
			<-r.Context().Done()
		}
		return 503, nil
	})
	for _, c := range []struct{ mode, reason string }{
		{"refused", sdk.ReasonWakeRefused}, {"timeout", sdk.ReasonWakeTimeout}, {"busy", sdk.ReasonBusy},
		{"unknown", sdk.ReasonWakeRefused}, {"500", sdk.ReasonWakeRefused}, {"404", sdk.ReasonWakeRefused}, {"none", sdk.ReasonWakeRefused},
	} {
		mode.Store(c.mode)
		a := g.get("w1")
		if a.status != 503 || a.retry != "5" || a.body != "service unavailable\n" || a.reason != c.reason {
			t.Errorf("hub says %s: %+v, want reason %s", c.mode, a, c.reason)
		}
	}
	if g.served.Load() != 0 {
		t.Errorf("the backend was reached %d times without a yes", g.served.Load())
	}
	// the hub does not answer inside wake_seconds + 3: the call ends and the answer is wake_timeout
	mode.Store("slow")
	if testing.Short() {
		t.Skip("the slow call takes 4 s")
	}
	if a := g.get("w1"); a.status != 503 || a.reason != sdk.ReasonWakeTimeout || a.took < 3500*time.Millisecond || a.took > 6*time.Second {
		t.Errorf("slow hub: %+v", a)
	}
	_ = hub
}

// A visitor who leaves while held. HAProxy 3.4.9 closes the call to the hub when
// it notices (curl: 10 of 10; a raw socket: 20 of 20 against a raw hub; this rig
// against a net/http hub: about two of three), and otherwise the hub's place is
// freed by the hub's own end of the wait (the hub bounds every hold by its
// wake_seconds). So the contract tested is: the proxy keeps serving, the held
// call ends when the hub ends it, and a place is never held beyond that.
func TestWakeVisitorLeaves(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 30}, false)
	release := make(chan struct{})
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return 200, nil
	})
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Id: w1\r\n\r\n")
	for i := 0; hub.parked.Load() == 0 && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if hub.parked.Load() != 1 {
		t.Fatalf("not held: parked %d", hub.parked.Load())
	}
	time.Sleep(300 * time.Millisecond)
	c.Close()
	if a := g.get("plain"); a.status != 200 {
		t.Errorf("the proxy after a visitor left: %+v", a)
	}
	close(release) // the hub ends the call, whether or not HAProxy closed it first
	for i := 0; hub.parked.Load() != 0 && i < 100; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if hub.parked.Load() != 0 {
		t.Errorf("the call to the hub did not end: parked %d", hub.parked.Load())
	}
	t.Logf("HAProxy closed the call of the visitor who left: %v", hub.gone.Load() == 1)
}

// R3: the hub's whole cap (512) held at once with tune.lua.maxmem at its
// product value, and meanwhile an address-ruled route (the script's other user)
// answers as its record says. TestLuaMemoryAtTheCaps holds the other actions at
// their caps; the sum is in stage-11-trial/hap/RESULT.md.
func TestWakeHoldAtTheCap(t *testing.T) {
	if testing.Short() {
		t.Skip("holds 512 requests")
	}
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 30, "w2": 30}, true)
	release := make(chan struct{})
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return 200, nil
	})
	const n = adapter.MaxParked // two routes of 256: the route's own bound
	var wg sync.WaitGroup
	var ok atomic.Int32
	before := g.pss()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a := g.get([]string{"w1", "w2"}[i%2]); a.status == 200 && a.body == "app" {
				ok.Add(1)
			}
		}()
	}
	for i := 0; g.held("w1")+g.held("w2") < n && i < 200; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if g.held("w1") != n/2 || g.held("w2") != n/2 {
		t.Fatalf("held %d and %d of %d", g.held("w1"), g.held("w2"), n)
	}
	if hub.started.Load() != 2 {
		t.Errorf("hub calls with %d held: %d, want one a route", n, hub.started.Load())
	}
	t.Logf("PSS before %d KiB, with %d held %d KiB", before, n, g.pss())
	allow := "1;7F000000/8;" // 127.0.0.1 allowed
	deny := "1;0A000000/8;"  // only 10/8: this peer is refused
	if a := g.get("g", "X-Ac: "+allow+"\r\n"); a.status != 200 {
		t.Errorf("an allowed route while %d are held: %+v", n, a)
	}
	if a := g.get("g", "X-Ac: "+deny+"\r\n"); a.status != 403 {
		t.Errorf("a refused route while %d are held: %+v", n, a)
	}
	close(release)
	wg.Wait()
	if int(ok.Load()) != n {
		t.Errorf("%d of %d held requests were answered by the backend", ok.Load(), n)
	}
	if strings.Contains(g.stderr.String(), "out of memory") || strings.Contains(g.stderr.String(), "not enough memory") {
		t.Errorf("out of memory:\n%.400s", g.stderr.String())
	}
}
