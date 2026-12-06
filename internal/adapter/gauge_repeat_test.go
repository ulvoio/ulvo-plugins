package adapter

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

func gaugeLines(f *fakeCore, from int) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls[from:] {
		for _, l := range c {
			if l.InFlight != nil {
				n++
			}
		}
	}
	return n
}

// Item 15: a non-zero gauge is sent at every flush, even unchanged, so that a
// new daemon learns of a request still open; a zero is sent once, when it
// changes, and an idle reporter sends nothing.
func TestGaugeNonZeroRepeats(t *testing.T) {
	f, cli := newFakeCore(t)
	cur := map[string]int{"r-1": 2, "r-2": 0}
	r := NewReporter(testReporter().log, func() map[string]int {
		m := map[string]int{}
		for k, v := range cur {
			m[k] = v
		}
		return m
	}, func() *sdk.Client { return cli })
	r.Meter().SetTable(tableOf(route1("r-1"), route1("r-2")))

	r.flush()
	if n := gaugeLines(f, 0); n != 1 {
		t.Fatalf("first flush: %d gauge lines, want 1 (only the non-zero)", n)
	}
	from := len(f.calls)
	if !r.flush() || gaugeLines(f, from) != 1 {
		t.Fatalf("an unchanged non-zero gauge was not sent again: %d lines", gaugeLines(f, from))
	}
	from = len(f.calls)
	cur["r-1"] = 0
	r.flush()
	if gaugeLines(f, from) != 1 {
		t.Fatalf("the final 0 was not sent")
	}
	from = len(f.calls)
	if r.flush() {
		t.Fatal("an idle flush reports busy")
	}
	if n := gaugeLines(f, from); n != 0 {
		t.Fatalf("zero gauges repeated: %d lines", n)
	}
}

// At rest the pump has no timer and makes no poll or call.
func TestPumpIdleIsSilent(t *testing.T) {
	f, cli := newFakeCore(t)
	var polls atomic.Int32
	r := NewReporter(testReporter().log, func() map[string]int { polls.Add(1); return map[string]int{"r-1": 0} }, func() *sdk.Client { return cli })
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { r.Pump(stop); close(done) }()
	time.Sleep(1500 * time.Millisecond)
	close(stop)
	<-done
	f.mu.Lock()
	n := f.n
	f.mu.Unlock()
	if polls.Load() != 0 || n != 0 {
		t.Fatalf("idle pump polled %d times and called the core %d times", polls.Load(), n)
	}
}
