package adapter

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Item 22 (hub half): a failed flight's answer is kept for FailedMemory per
// route and answered without a flight or a core call; Applied clears it when
// the route changes or gets a backend, and drops it with its route.
func TestWakeHubFailedAnswerIsRemembered(t *testing.T) {
	fw := &fakeWaker{err: errors.New("refused")}
	h, c := startHub(t, fw)
	clock := time.Unix(1000, 0)
	var cm sync.Mutex
	h.now = func() time.Time { cm.Lock(); defer cm.Unlock(); return clock }
	adv := func(d time.Duration) { cm.Lock(); clock = clock.Add(d); cm.Unlock() }
	route := WakeRoute{Wake: true, Seconds: 5, Group: "g"}
	h.Applied(map[string]WakeRoute{"r": route})

	if r := get(c, "r"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
		t.Fatalf("first: %+v", r)
	}
	for i := 0; i < 20; i++ {
		if r := get(c, "r"); r.code != 503 || r.reason != sdk.ReasonWakeRefused {
			t.Fatalf("remembered %d: %+v", i, r)
		}
	}
	if n := fw.calls.Load(); n != 1 {
		t.Fatalf("%d core calls while the answer was remembered, want 1", n)
	}

	// the same table applied again keeps the memory
	h.Applied(map[string]WakeRoute{"r": route})
	get(c, "r")
	if n := fw.calls.Load(); n != 1 {
		t.Fatalf("an unchanged route cleared the memory: %d calls", n)
	}

	// a changed route clears it
	route.Seconds = 9
	h.Applied(map[string]WakeRoute{"r": route})
	get(c, "r")
	if n := fw.calls.Load(); n != 2 {
		t.Fatalf("a changed route kept the memory: %d calls", n)
	}

	// it ends after FailedMemory
	adv(FailedMemory + time.Millisecond)
	get(c, "r")
	if n := fw.calls.Load(); n != 3 {
		t.Fatalf("an old answer was not forgotten: %d calls", n)
	}

	// a route that is gone takes its memory
	h.Applied(map[string]WakeRoute{})
	h.mu.Lock()
	left := len(h.failed)
	h.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d remembered answers for no route", left)
	}

	// a backend clears it, and the route answers
	h.Applied(map[string]WakeRoute{"r": route})
	get(c, "r") // fails again, remembered
	route.Backends = []string{"10.0.0.2:80"}
	h.Applied(map[string]WakeRoute{"r": route})
	if r := get(c, "r"); r.code != 200 || r.backend != "10.0.0.2:80" {
		t.Fatalf("with a backend: %+v", r)
	}
	h.mu.Lock()
	left = len(h.failed)
	h.mu.Unlock()
	if left != 0 {
		t.Fatalf("a route with a backend keeps %d remembered answers", left)
	}
}

// A timeout is remembered like a refusal, with its reason.
func TestWakeHubTimeoutIsRemembered(t *testing.T) {
	fw := &fakeWaker{answer: sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeTimeout}}
	h, c := startHub(t, fw)
	h.Applied(map[string]WakeRoute{"r": {Wake: true, Seconds: 5}})
	for i := 0; i < 3; i++ {
		if r := get(c, "r"); r.code != 503 || r.reason != sdk.ReasonWakeTimeout {
			t.Fatalf("%d: %+v", i, r)
		}
	}
	if n := fw.calls.Load(); n != 1 {
		t.Fatalf("%d core calls", n)
	}
}
