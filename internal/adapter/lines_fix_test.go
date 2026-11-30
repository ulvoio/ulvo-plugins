package adapter

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// fastClock gives every line its own tokens: the per-route bucket is not what
// these tests are about.
func fastClock(r *Reporter) {
	t0 := time.Unix(1000, 0)
	r.meter.now = func() time.Time { t0 = t0.Add(10 * time.Millisecond); return t0 }
}

func longLine(id string) []byte {
	return []byte(`{"id":"` + id + `","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","ua":"` +
		strings.Repeat("u", 250) + `","p":"/` + strings.Repeat("p", 500) + `"}`)
}

// S3: one flooded route cannot take the queue from the others while the core
// is slow; the others' lines are queued and sent.
func TestPendingShareOfOneRoute(t *testing.T) {
	r, f := manyRoutesReporter(t, 2)
	fastClock(r)
	a, b := longLine("r-1000"), longLine("r-1001")
	for i := 0; i < 5000; i++ { // the sender is blocked: nothing flushes
		r.add(a)
	}
	if r.routeBytes["r-1000"] > maxRouteBytes || r.pendBytes > maxRouteBytes {
		t.Fatalf("route A holds %d bytes, share %d", r.routeBytes["r-1000"], maxRouteBytes)
	}
	if r.drop == 0 {
		t.Fatal("nothing of the flood was dropped")
	}
	for i := 0; i < 5; i++ {
		r.add(b)
	}
	nb := 0
	for _, l := range r.pend {
		if l.ID == "r-1001" {
			nb++
		}
	}
	if nb != 5 {
		t.Fatalf("route B has %d of 5 lines queued", nb)
	}
	r.flush()
	got := 0
	f.mu.Lock()
	for _, c := range f.calls {
		for _, l := range c {
			if l.ID == "r-1001" && isRequestLine(&l) {
				got++
			}
		}
	}
	f.mu.Unlock()
	if got != 5 {
		t.Fatalf("route B's lines sent: %d, want 5", got)
	}
	// the share starts again after a take
	r.add(a)
	if r.routeBytes["r-1000"] == 0 || r.routeBytes["r-1000"] > 2000 {
		t.Fatalf("share after take: %d", r.routeBytes["r-1000"])
	}
}

// S4: after the first failed call, the flush ends: the other calls are not
// tried, their request lines are counted as dropped, the totals are marked to
// go again.
func TestFlushEndsAtFirstFailure(t *testing.T) {
	r, f := manyRoutesReporter(t, 1)
	fastClock(r)
	f.fail[1] = true
	line := []byte(`{"id":"r-1000","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","p":"/x"}`)
	const n = 1000 // with the totals: three calls (500, 500, 2), below the route's share
	for i := 0; i < n; i++ {
		r.add(line)
	}
	if len(r.pend) != n {
		t.Fatalf("%d pending, want %d", len(r.pend), n)
	}
	r.flush()
	f.mu.Lock()
	calls, tried := len(f.calls), f.n
	f.mu.Unlock()
	if tried != 1 || calls != 0 {
		t.Fatalf("%d calls tried, %d arrived; want 1 and 0", tried, calls)
	}
	if r.meter.dropped != n {
		t.Fatalf("dropped %d, want %d", r.meter.dropped, n)
	}
	r.flush() // the totals come again, with the proxy line and the drop count
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) != 1 || f.calls[0][0].Proxy == nil || f.calls[0][0].Proxy.LinesDropped != n {
		t.Fatalf("calls %d, next proxy line %+v", len(f.calls), f.calls[0][0].Proxy)
	}
}

// A stopped pump ends a call in progress.
func TestPumpStopEndsFlush(t *testing.T) {
	r := testReporter()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { r.Pump(stop); close(done) }()
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Pump did not return")
	}
}

// The queue and the batches of a flush in numbers (S5): the heap at the bound
// and while it is sent. The bounds are loose; the numbers are in the log.
func TestPendingHeapAtTheBound(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	for _, c := range []struct {
		name string
		line func(id string) []byte
	}{
		{"long lines", longLine},
		{"short lines", func(id string) []byte {
			return []byte(`{"id":"` + id + `","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","p":"/x"}`)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := testReporter()
			fastClock(r)
			var routes []sdk.ProxyRoute
			var lines [][]byte
			for i := 0; i < 12; i++ {
				id := "r-" + strconv.Itoa(i)
				routes = append(routes, route1(id, "s1"))
				lines = append(lines, c.line(id))
			}
			r.meter.SetTable(tableOf(routes...))
			base := heap()
			for i := 0; i < 20000; i++ {
				r.add(lines[i%12])
			}
			queued := heap() - base
			pend := r.take()
			q := &sendQueue{segs: [][]sdk.ProxyLine{nil, pend, nil}}
			var first uint64
			for i := 0; ; i++ {
				b, _ := q.next()
				if len(b) == 0 {
					break
				}
				q.release()
				if i == 0 {
					first = heap() - base
				}
			}
			t.Logf("%d lines queued: heap %.2f MiB; after the first batch is sent and released %.2f MiB",
				len(pend), float64(queued)/(1<<20), float64(first)/(1<<20))
			if queued > 6<<20 {
				t.Fatalf("queue holds %d bytes of heap", queued)
			}
			if first >= queued {
				t.Fatalf("a released batch freed nothing: %d then %d", queued, first)
			}
		})
	}
}

// S6: a 499 is the client's unless the proxy gives a termination state that
// does not start with C (HAProxy: the application sent the 499 itself); nginx
// gives none and cannot tell.
func TestReasonOf499NeedsCUnderHAProxy(t *testing.T) {
	hook := func(int, string, string) string { return "" }
	for term, want := range map[string]string{"": sdk.ReasonClientClosed, "CH--": sdk.ReasonClientClosed, "CR--": sdk.ReasonClientClosed, "----": "", "SH--": ""} {
		if got := reasonOf(hook, 499, nil, []byte(term), "10.0.0.2:80"); got != want {
			t.Errorf("term %q: %q, want %q", term, got, want)
		}
	}
}

// L10: under nginx (no termination state) a user agent of "-" is the
// visitor's text; under HAProxy "-" is an absent header.
func TestUserAgentDash(t *testing.T) {
	r := testReporter()
	fastClock(r)
	base := `{"id":"r-1","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","ua":"-","rf":"-","p":"/"`
	r.add([]byte(base + `}`))
	r.add([]byte(strings.Replace(base, `"b":"s1",`, `"b":"s1","f":"----",`, 1) + `}`))
	if len(r.pend) != 2 || r.pend[0].UserAgent != "-" || r.pend[1].UserAgent != "" {
		t.Fatalf("pending %+v", r.pend)
	}
}
