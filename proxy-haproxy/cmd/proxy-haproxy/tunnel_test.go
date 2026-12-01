package main

import (
	"strings"
	"testing"
)

// An upgraded connection is idle for at most 300 s (the defaults of both
// defaults sections), and 3600 s only on a route with max_requests of 1 to 100
// and on a route to the daemon with no timeout (PROTOCOL 13.13, the same rule as
// the nginx plugin's timeTier). A route's own timeout does not shorten it.
func TestTunnelTimeoutTiers(t *testing.T) {
	m := mustParse(t, testTable())
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	cfg := m.text(l, testListeners(), true).cfg()
	if n := strings.Count(cfg, "timeout tunnel 300s\n"); n != 2 {
		t.Errorf("%d defaults sections with timeout tunnel 300s, want 2", n)
	}
	if strings.Contains(cfg, "\n    timeout tunnel 1h") || strings.Contains(cfg, "\n    timeout tunnel 3600s") {
		t.Error("a defaults section has the long tunnel timeout")
	}
	for _, want := range []string{
		"http-request set-timeout tunnel 3600s if { var(txn.qbm) -m int ge 1 } { var(txn.qbm) -m int le 100 }",
		"http-request set-timeout tunnel 3600s if { var(txn.dk) -m found } { var(txn.to) -m int ge 3600000 }",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	// a frontend cannot set the timeout ("no backend capability" in HAProxy 3.4.8):
	// the rules are in the defaults the backends use, not in a frontend
	d, f := strings.Index(cfg, "defaults routes"), strings.Index(cfg, "frontend ")
	j := strings.Index(cfg, "set-timeout tunnel 3600s")
	if !(d >= 0 && f > d && j > d && j < f) {
		t.Errorf("order: defaults routes %d, tunnel rule %d, first frontend %d", d, j, f)
	}
	if strings.Count(cfg, "set-timeout tunnel") != 2 {
		t.Errorf("%d set-timeout tunnel rules, want 2", strings.Count(cfg, "set-timeout tunnel"))
	}
}
