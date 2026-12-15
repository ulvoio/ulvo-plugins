//go:build linux

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// heldCore is a core whose wake calls wait until release is closed.
type heldCore struct{ release chan struct{} }

func (c heldCore) ProxyWake(ctx context.Context, _ string) (sdk.ProxyWakeAnswer, error) {
	select {
	case <-c.release:
		return sdk.ProxyWakeAnswer{Ready: true}, nil
	case <-ctx.Done():
		return sdk.ProxyWakeAnswer{}, ctx.Err()
	}
}

// workersHeap is what the workers' heaps hold of the memory, in KiB.
func (r *rig) workersHeap(t *testing.T) (kib int) {
	t.Helper()
	master := r.n.pid.Load()
	kids, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", master, master))
	if err != nil {
		t.Skip(err)
	}
	for _, p := range strings.Fields(string(kids)) {
		b, _ := os.ReadFile("/proc/" + p + "/smaps")
		heap := false // Linux may list one heap as several mappings
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 5 && strings.Contains(f[0], "-") {
				heap = f[len(f)-1] == "[heap]"
			} else if heap && strings.HasPrefix(l, "Rss:") {
				n := 0
				_, _ = fmt.Sscan(strings.TrimPrefix(l, "Rss:"), &n)
				kib += n
			}
		}
	}
	return kib
}

// A burst of held requests costs nginx about 70 KiB each; when they are
// released the memory goes back to the system (mallocTunables).
func TestHardeningMemoryOfHeldRequestsGoesBack(t *testing.T) {
	const held = 256
	be := newBackend("A", nil)
	be.srv.Config.SetKeepAlivesEnabled(false)
	defer be.srv.Close()
	table := func(asleep bool) sdk.ProxyTable {
		var rts []sdk.ProxyRoute
		for i := range 3 { // the third always sleeps: the configuration does not change
			rt := sdk.ProxyRoute{ID: fmt.Sprintf("w%d", i), Host: "a.example.test", Path: fmt.Sprintf("/w%d", i), AllowPlainHTTP: true, SecurityHeaders: "default"}
			if asleep || i == 2 {
				rt.Wake, rt.WakeSeconds, rt.WakeGroup = true, 60, fmt.Sprintf("p%d", i)
			} else {
				rt.Backends = []sdk.ProxyBackend{{Addr: strings.TrimPrefix(be.srv.URL, "http://"), Weight: 1}}
			}
			rts = append(rts, rt)
		}
		return wakeTable(rts...)
	}
	r := newRig(t, table(true), map[string]*testBackend{"A": be})
	core := heldCore{release: make(chan struct{})}
	hub := adapter.NewWakeHub(r.dir, core)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _ = hub.Serve(ctx) }()
	hub.Applied(wakeRoutes(table(true)))
	rest := r.workersHeap(t)

	var wg sync.WaitGroup
	var ok atomic.Int32
	tr := &http.Transport{DisableKeepAlives: true}
	for i := range held {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d/w%d/x", r.port, i%2), nil)
			req.Host = "a.example.test"
			if res, err := tr.RoundTrip(req); err == nil {
				res.Body.Close()
				if res.StatusCode == 200 {
					ok.Add(1)
				}
			}
		}()
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if g := r.n.gauges(); g["w0"]+g["w1"] == held {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not all are held: %v", r.n.gauges())
		}
	}
	during := r.workersHeap(t)
	r.apply(table(false))
	hub.Applied(wakeRoutes(table(false)))
	close(core.release)
	wg.Wait()
	if ok.Load() != held {
		t.Errorf("%d of %d held requests were answered with 200", ok.Load(), held)
	}
	after := 0
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if after = r.workersHeap(t); after-rest < (during-rest)/4 {
			break
		}
	}
	t.Logf("the workers' heaps: %d KiB at rest, %d with %d held, %d after", rest, during, held, after)
	if during-rest < 4096 {
		t.Fatalf("the held requests took only %d KiB: this test measures nothing", during-rest)
	}
	if after-rest >= (during-rest)/4 {
		t.Errorf("%d of the %d KiB of the held requests stay", after-rest, during-rest)
	}
}
