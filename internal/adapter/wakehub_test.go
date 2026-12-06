package adapter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// fakeWaker answers ProxyWake when release is closed (or at once when it is
// nil); it counts the calls.
type fakeWaker struct {
	calls   atomic.Int32
	release chan struct{}
	answer  sdk.ProxyWakeAnswer
	err     error
}

func (f *fakeWaker) ProxyWake(ctx context.Context, id string) (sdk.ProxyWakeAnswer, error) {
	f.calls.Add(1)
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			return sdk.ProxyWakeAnswer{}, ctx.Err()
		}
	}
	return f.answer, f.err
}

func startHub(t *testing.T, w Waker) (*WakeHub, *http.Client) {
	t.Helper()
	dir, err := os.MkdirTemp("", "wk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	h := NewWakeHub(dir, w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Serve(ctx); close(done) }()
	// a clean heap for the next test: lines_fix_test measures heap differences
	// and a collection of our garbage in the middle of it reads as a negative size
	t.Cleanup(func() { cancel(); <-done; runtime.GC(); runtime.GC() })
	sock := filepath.Join(dir, WakeSocket)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return h, &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
}

type wres struct {
	code    int
	backend string
	reason  string
	err     error
}

func get(c *http.Client, id string) wres {
	return getCtx(context.Background(), c, id)
}

func getCtx(ctx context.Context, c *http.Client, id string) wres {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://wake/wake?id="+id, nil)
	resp, err := c.Do(req)
	if err != nil {
		return wres{err: err}
	}
	defer resp.Body.Close()
	return wres{code: resp.StatusCode, backend: resp.Header.Get(HeaderBackend), reason: resp.Header.Get(HeaderReason)}
}

func waitParked(t *testing.T, h *WakeHub, id string, n int) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if h.Parked(id) == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("parked(%s) = %d, want %d", id, h.Parked(id), n)
}

func TestWakeHubSocketMode(t *testing.T) {
	h, _ := startHub(t, &fakeWaker{})
	_ = h
	if os.Geteuid() == 0 {
		t.Skip("root")
	}
	// startHub waited for the file
	dir := h.dir
	st, err := os.Stat(filepath.Join(dir, WakeSocket))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestWakeHubIdChecks(t *testing.T) {
	fw := &fakeWaker{}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{
		"plain":  {Backends: []string{"10.0.0.2:80"}},
		"closed": {},
	})
	if r := get(c, "unknown"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
		t.Fatalf("unknown: %+v", r)
	}
	if r := get(c, "closed"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
		t.Fatalf("no wake, no backend: %+v", r)
	}
	if r := get(c, "plain"); r.code != 200 || r.backend != "10.0.0.2:80" {
		t.Fatalf("a route with a backend: %+v", r)
	}
	if r := get(c, "a%0d%0ab"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
		t.Fatalf("bad id: %+v", r)
	}
	if fw.calls.Load() != 0 {
		t.Fatalf("the core was called %d times", fw.calls.Load())
	}
}

func TestWakeHubManyOneCallBackendFromTable(t *testing.T) {
	fw := &fakeWaker{release: make(chan struct{}), answer: sdk.ProxyWakeAnswer{Ready: true, Message: "6.6.6.6:1"}}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 5}})
	var wg sync.WaitGroup
	res := make([]wres, 20)
	for i := range res {
		wg.Add(1)
		go func() { defer wg.Done(); res[i] = get(c, "r") }()
	}
	waitParked(t, h, "r", 20)
	h.Applied(map[string]WakeRoute{"r": {Wake: false, Seconds: 5, Backends: []string{"10.1.1.1:8080"}}})
	close(fw.release)
	wg.Wait()
	for i, r := range res {
		if r.code != 200 || r.backend != "10.1.1.1:8080" {
			t.Fatalf("%d: %+v", i, r)
		}
	}
	if fw.calls.Load() != 1 {
		t.Fatalf("%d core calls", fw.calls.Load())
	}
	if h.Parked("r") != 0 {
		t.Fatal("still parked")
	}
}

func TestWakeHubReadyWithoutBackendIsRefused(t *testing.T) {
	fw := &fakeWaker{answer: sdk.ProxyWakeAnswer{Ready: true}}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 5}})
	if r := get(c, "r"); r.code != 503 || r.reason != sdk.ReasonWakeRefused || r.backend != "" {
		t.Fatalf("%+v", r)
	}
}

func TestWakeHubReasons(t *testing.T) {
	for _, tc := range []struct {
		name string
		fw   *fakeWaker
		want string
	}{
		{"refused", &fakeWaker{answer: sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeRefused}}, sdk.ReasonWakeRefused},
		{"timeout", &fakeWaker{answer: sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeTimeout}}, sdk.ReasonWakeTimeout},
		{"core error", &fakeWaker{err: errors.New("down")}, sdk.ReasonWakeRefused},
		{"deadline", &fakeWaker{err: context.DeadlineExceeded}, sdk.ReasonWakeTimeout},
		{"odd reason", &fakeWaker{answer: sdk.ProxyWakeAnswer{Reason: "x\r\ny"}}, sdk.ReasonWakeRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, c := startHub(t, tc.fw)
			h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 5, Backends: nil}})
			if r := get(c, "r"); r.code != 503 || r.reason != tc.want {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func fill(c *http.Client, ids []string, per int) (*sync.WaitGroup, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, id := range ids {
		for i := 0; i < per; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// a dial can fail when 256 clients connect at once (the listen
				// backlog): try again, a visitor of nginx would be a new connection
				for ctx.Err() == nil {
					if r := getCtx(ctx, c, id); r.err == nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
		}
	}
	return &wg, cancel
}

func TestWakeHubBounds(t *testing.T) {
	fw := &fakeWaker{release: make(chan struct{})}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{
		"a": {Wake: true, Seconds: 30}, "b": {Wake: true, Seconds: 30}, "c": {Wake: true, Seconds: 30},
		"g1": {Wake: true, Seconds: 30, Group: "p1"}, "g2": {Wake: true, Seconds: 30, Group: "p1"},
		"o": {Wake: true, Seconds: 30, Group: "p2"},
	})
	// the group: 128 of two routes together, the next one is busy at once; another project is not
	wg, cancel := fill(c, []string{"g1", "g2"}, MaxParkedPerGroup/2)
	waitParked(t, h, "g1", MaxParkedPerGroup/2)
	waitParked(t, h, "g2", MaxParkedPerGroup/2)
	if r := get(c, "g1"); r.code != 503 || r.reason != sdk.ReasonBusy {
		t.Fatalf("group: %+v", r)
	}
	if r := get(c, "g2"); r.code != 503 || r.reason != sdk.ReasonBusy {
		t.Fatalf("group: %+v", r)
	}
	wg2, cancel2 := fill(c, []string{"o"}, 1)
	waitParked(t, h, "o", 1)
	cancel2()
	wg2.Wait()
	// the route: 256 with no group, the next is busy
	wg3, cancel3 := fill(c, []string{"a"}, MaxParkedPerRoute)
	waitParked(t, h, "a", MaxParkedPerRoute)
	if r := get(c, "a"); r.code != 503 || r.reason != sdk.ReasonBusy {
		t.Fatalf("route: %+v", r)
	}
	// all: 128 + 256 are parked; 128 more of b make 512, the next of c is busy
	wg4, cancel4 := fill(c, []string{"b"}, MaxParked-MaxParkedPerGroup-MaxParkedPerRoute)
	waitParked(t, h, "b", MaxParked-MaxParkedPerGroup-MaxParkedPerRoute)
	if r := get(c, "c"); r.code != 503 || r.reason != sdk.ReasonBusy {
		t.Fatalf("total: %+v", r)
	}
	if fw.calls.Load() != 5 {
		t.Fatalf("%d core calls, want one per route (g1 g2 o a b)", fw.calls.Load())
	}
	// visitors leave: the places are free, the wake goes on
	cancel()
	cancel3()
	cancel4()
	wg.Wait()
	wg3.Wait()
	wg4.Wait()
	for _, id := range []string{"g1", "g2", "a", "b"} {
		waitParked(t, h, id, 0)
	}
	h.mu.Lock()
	left := h.total + len(h.groups) + len(h.parked)
	h.mu.Unlock()
	if left != 0 {
		t.Fatalf("counters left: %d", left)
	}
	close(fw.release)
}

func TestWakeHubAppliedReleasesGoneRoute(t *testing.T) {
	fw := &fakeWaker{release: make(chan struct{})}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 30}})
	ch := make(chan wres, 1)
	go func() { ch <- get(c, "r") }()
	waitParked(t, h, "r", 1)
	h.Applied(map[string]WakeRoute{})
	select {
	case r := <-ch:
		if r.code != 503 || r.reason != sdk.ReasonWakeRefused {
			t.Fatalf("%+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not released")
	}
	close(fw.release)
}

func TestWakeHubNoGoroutineLeftAtRest(t *testing.T) {
	fw := &fakeWaker{answer: sdk.ProxyWakeAnswer{Ready: true}}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 5, Backends: []string{"10.0.0.9:1"}}})
	for i := 0; i < 20; i++ {
		get(c, "r")
	}
	h.mu.Lock()
	n := len(h.flights)
	h.mu.Unlock()
	if n != 0 || h.Parked("r") != 0 {
		t.Fatalf("flights %d parked %d", n, h.Parked("r"))
	}
}
