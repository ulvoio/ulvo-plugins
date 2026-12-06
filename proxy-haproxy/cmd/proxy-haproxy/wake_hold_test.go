//go:build linux

package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 11b: the smaller hold. One call to the hub for each route (the lead),
// the other held requests wait in Lua; the bounds are the script's; the count
// of the gauge is the script's. The real script on a real HAProxy, a fake hub.

func waitFor(t *testing.T, what string, tries int, ok func() bool) {
	t.Helper()
	for i := 0; i < tries; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("not reached: %s", what)
}

// holdRaw sends a request and keeps the connection open; the caller closes it.
func (g *wakeRig) holdRaw(id string) net.Conn {
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port))
	if err != nil {
		g.t.Fatal(err)
	}
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Id: %s\r\n\r\n", id)
	return c
}

func TestWakeManyAtOnceMakeOneHubCall(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 10}, false)
	hub := startFakeHub(t, g.dir, hubOK(800*time.Millisecond))
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a := g.get("w1"); a.status == 200 && a.body == "app" {
				ok.Add(1)
			}
		}()
	}
	waitFor(t, "60 held", 100, func() bool { return g.held("w1") >= 50 })
	if hub.started.Load() != 1 {
		t.Errorf("hub calls while held: %d", hub.started.Load())
	}
	wg.Wait()
	if ok.Load() != 60 || hub.started.Load() != 1 || g.served.Load() != 60 {
		t.Errorf("answered %d, hub calls %d, backend %d", ok.Load(), hub.started.Load(), g.served.Load())
	}
	if n := g.held("w1"); n != 0 {
		t.Errorf("the gauge count after the wake: %d", n)
	}
}

func TestWakeNoReachesAllWaitersAndFlightIsNotReused(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 10}, false)
	var mode atomic.Value
	mode.Store("no")
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		time.Sleep(500 * time.Millisecond)
		if mode.Load() == "no" {
			return 503, map[string]string{"Ulvo-Reason": sdk.ReasonWakeTimeout}
		}
		return 200, nil
	})
	var wg sync.WaitGroup
	var no atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a := g.get("w1"); a.status == 503 && a.reason == sdk.ReasonWakeTimeout && a.retry == "5" {
				no.Add(1)
			}
		}()
	}
	wg.Wait()
	if no.Load() != 20 || hub.started.Load() != 1 {
		t.Errorf("503 wake_timeout for %d of 20, hub calls %d", no.Load(), hub.started.Load())
	}
	// S2: the no is not kept; a later request asks the hub again and is served
	mode.Store("yes")
	if a := g.get("w1"); a.status != 200 || hub.started.Load() != 2 {
		t.Errorf("later request: %+v, hub calls %d", a, hub.started.Load())
	}
}

// The three bounds, answered busy at once, the same numbers as the hub's.
func TestWakeBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("holds 512 requests")
	}
	wake := map[string]int{"w1": 30, "w2": 30, "g1-a": 30, "g1-b": 30, "g2-a": 30, "g3-a": 30, "g4-a": 30}
	g := startWakeRig(t, luaMaxMemMiB, wake, false)
	release := make(chan struct{})
	startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return 200, nil
	})
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	hold := func(id string, n int) {
		for i := 0; i < n; i++ {
			conns = append(conns, g.holdRaw(id))
		}
	}
	busy := func(what, id string) {
		t.Helper()
		if a := g.get(id); a.status != 503 || a.reason != sdk.ReasonBusy || a.retry != "5" || a.took > 2*time.Second {
			t.Errorf("%s: %+v", what, a)
		}
	}
	// a route: 256
	hold("w1", 256)
	waitFor(t, "256 held", 200, func() bool { return g.held("w1") == 256 })
	busy("the 257th of a route", "w1")
	// a group: 128 in a route and the others of the group
	hold("g1-a", 100)
	hold("g1-b", 28)
	waitFor(t, "group full", 200, func() bool { return g.held("g1-a")+g.held("g1-b") == 128 })
	busy("the 129th of a group", "g1-b")
	busy("the 129th of a group, the other route", "g1-a")
	// the total: 256 + 128 + 128 = 512
	hold("g2-a", 128)
	waitFor(t, "512 held", 200, func() bool { return g.held("g2-a") == 128 })
	busy("the 513th", "w2")
	busy("the 513th of a group not full", "g3-a")
	// a held request that is answered frees its place
	close(release)
	waitFor(t, "all answered", 200, func() bool { return g.held("w1")+g.held("g1-a")+g.held("g1-b")+g.held("g2-a") == 0 })
	if a := g.get("w2"); a.status != 200 {
		t.Errorf("after the wake: %+v", a)
	}
}

// The visitor of the lead leaves: a waiter becomes the lead (found by the
// stamp) and asks the hub again; the hub is called once at a time.
func TestWakeLeadLeavesAndAWaiterTakesOver(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the lease (about 6 s)")
	}
	// 8 s: a waiter's place ends at 11 s, after the lease (5 s) and the stamp's
	// second; the dropped lead's own place ends then too
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 8}, false)
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		if calls.Add(1) == 1 { // the first call is never answered
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return 503, nil
		}
		return 200, nil
	})
	c := g.holdRaw("w1") // the lead
	waitFor(t, "lead held", 100, func() bool { return g.held("w1") == 1 })
	var wg sync.WaitGroup
	var res atomic.Value
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.Store(g.get("w1"))
		}()
	}
	waitFor(t, "4 held", 100, func() bool { return g.held("w1") == 4 })
	c.Close() // the lead's visitor leaves
	start := time.Now()
	wg.Wait()
	a := res.Load().(wakeAnswer)
	if a.status != 200 || a.body != "app" {
		t.Errorf("waiter after the lead left: %+v (after %v)", a, time.Since(start))
	}
	if hub.started.Load() < 2 || hub.started.Load() > 3 {
		t.Errorf("hub calls: %d", hub.started.Load())
	}
	waitFor(t, "counts back to 0", 400, func() bool { return g.held("w1") == 0 })
}

// S1: every held connection (the lead and the waiters) is closed without an
// answer. HAProxy ends their coroutines; nothing of the script runs. The counts
// return to 0 at the places' deadlines and the next request wakes the service.
func TestWakeDroppedHoldsFreeTheirPlaces(t *testing.T) {
	if testing.Short() {
		t.Skip("holds 512 requests and waits for their deadlines")
	}
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 1, "w2": 1}, false)
	var open atomic.Bool
	hub := startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		if open.Load() {
			return 200, nil
		}
		select {
		case <-time.After(20 * time.Second):
		case <-r.Context().Done():
		}
		return 503, nil
	})
	var conns []net.Conn
	for i := 0; i < 512; i++ {
		conns = append(conns, g.holdRaw([]string{"w1", "w2"}[i%2]))
	}
	waitFor(t, "512 held", 300, func() bool { return g.held("w1")+g.held("w2") == 512 })
	for _, c := range conns {
		c.Close()
	}
	// the places end at their deadline (1 s + 3 s); `ulvo wake` sweeps them
	waitFor(t, "counts back to 0", 400, func() bool { return g.held("w1")+g.held("w2") == 0 })
	// S1's premise, as HAProxy says it: the actions were dropped, not finished
	t.Logf("actions aborted by HAProxy: %d of 512 (log lines \"unable to yield\")", strings.Count(g.stderr.String(), "unable to yield"))
	open.Store(true)
	before := hub.started.Load()
	if a := g.get("w1"); a.status != 200 || a.body != "app" {
		t.Errorf("the next request after the drop: %+v", a)
	}
	if hub.started.Load() <= before {
		t.Errorf("the next request did not ask the hub")
	}
	if n := g.held("w1") + g.held("w2"); n != 0 {
		t.Errorf("counts after: %d", n)
	}
}

// Places of visitors who left are cut when the wake answers: 128 requests held
// on route A (one stays, 127 leave), the wake answers; within 2 s a request of
// route B of the same group is held, not busy, and `ulvo wake` shows 0 for A.
func TestWakeAnsweredFlightCutsDroppedPlaces(t *testing.T) {
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"g1-a": 60, "g1-b": 60}, false)
	openA := make(chan struct{})
	releaseB := make(chan struct{})
	startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		ch := releaseB
		if id == "g1-a" {
			ch = openA
		}
		select {
		case <-ch:
		case <-r.Context().Done():
		}
		return 200, nil
	})
	lead := make(chan wakeAnswer, 1)
	go func() { lead <- g.get("g1-a") }()
	waitFor(t, "lead held", 100, func() bool { return g.held("g1-a") == 1 })
	var conns []net.Conn
	for i := 0; i < 127; i++ {
		conns = append(conns, g.holdRaw("g1-a"))
	}
	waitFor(t, "128 held", 200, func() bool { return g.held("g1-a") == 128 })
	for _, c := range conns {
		c.Close()
	}
	close(openA)
	if a := <-lead; a.status != 200 {
		t.Fatalf("lead: %+v", a)
	}
	waitFor(t, "A back to 0 within 2 s", 40, func() bool { return g.held("g1-a") == 0 })
	b := make(chan wakeAnswer, 1)
	go func() { b <- g.get("g1-b") }()
	waitFor(t, "B held, not busy", 40, func() bool { return g.held("g1-b") == 1 })
	select {
	case a := <-b:
		t.Fatalf("B answered while its wake is open: %+v", a)
	default:
	}
	close(releaseB)
	if a := <-b; a.status != 200 {
		t.Errorf("B after its wake: %+v", a)
	}
}

// A take-over lead keeps its own slot's deadline: a 4 s wake gives the waiter
// a place until 7 s; it takes over at about 6 s (the first lead's stamp) and
// must end at 7 s, not restart the clock (which would end it at about 13 s).
func TestWakeTakeOverKeepsItsOwnDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the lease")
	}
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 4}, false)
	var calls atomic.Int32
	startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		calls.Add(1)
		<-r.Context().Done() // never answers
		return 503, nil
	})
	c1 := g.holdRaw("w1") // the first lead
	waitFor(t, "lead held", 100, func() bool { return g.held("w1") == 1 })
	start := time.Now()
	res := make(chan wakeAnswer, 1)
	go func() { res <- g.get("w1") }() // a waiter: takes over when the stamp is old, ends at its own deadline (4 s + 3 s)
	waitFor(t, "2 held", 100, func() bool { return g.held("w1") == 2 })
	c1.Close()
	a := <-res
	if took := time.Since(start); a.status != 503 || a.reason != "wake_timeout" || took > 8*time.Second {
		t.Errorf("take-over: %+v after %v, want wake_timeout by about 7 s", a, took)
	}
	waitFor(t, "counts 0", 100, func() bool { return g.held("w1") == 0 })
}
