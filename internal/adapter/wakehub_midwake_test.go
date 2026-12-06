package adapter

import (
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// A table applied while the service starts names the route without the wake
// mark and without a backend (the service is no longer asleep, not yet
// ready). The parked requests stay parked, a new one joins them, and all are
// answered when the table with the backend is applied and the core says ready
// (the recheck of round 11a: 20 held under HAProxy all got 503 after 1.3 s).
func TestWakeHubKeepsTheFlightWhenTheMarkIsDropped(t *testing.T) {
	fw := &fakeWaker{release: make(chan struct{}), answer: sdk.ProxyWakeAnswer{Ready: true}}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 30, Group: "g"}})
	ch := make(chan wres, 3)
	for i := 0; i < 2; i++ {
		go func() { ch <- get(c, "r") }()
	}
	waitParked(t, h, "r", 2)
	h.Applied(map[string]WakeRoute{"r": {Seconds: 30, Group: "g"}})
	go func() { ch <- get(c, "r") }() // a visitor who comes after the table
	waitParked(t, h, "r", 3)
	select {
	case r := <-ch:
		t.Fatalf("released by the table without the mark: %+v", r)
	case <-time.After(100 * time.Millisecond):
	}
	h.Applied(map[string]WakeRoute{"r": {Seconds: 30, Group: "g", Backends: []string{"10.0.0.9:8080"}}})
	close(fw.release)
	for i := 0; i < 3; i++ {
		select {
		case r := <-ch:
			if r.code != 200 || r.backend != "10.0.0.9:8080" {
				t.Fatalf("%+v", r)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not answered")
		}
	}
	if n := fw.calls.Load(); n != 1 {
		t.Fatalf("%d calls to the core, want 1", n)
	}
	// Without a flight the route without the mark is refused as before.
	h.Applied(map[string]WakeRoute{"r": {Seconds: 30, Group: "g"}})
	if r := get(c, "r"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
		t.Fatalf("no flight, no mark: %+v", r)
	}
}
