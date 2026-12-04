package main

import (
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// mergeFlags (a half-pushed hosts map) must keep every flag maps() writes: the
// set is read from maps() of hosts that have every property, not repeated.
func TestMergeFlagsKeepsEveryFlagMapsWrites(t *testing.T) {
	m := &model{Hosts: map[string]host{
		"a.test": {Name: "a.test", TLS: true, Redirect: true, HSTS: true, Guarded: true, HasExact: true,
			CaseGuard: true, StripBasic: true, Proxied: sdk.ProxiedLock},
		"b.test": {Name: "b.test", Proxied: sdk.ProxiedOpen},
	}}
	written := map[rune]bool{}
	for _, ln := range strings.Split(strings.TrimSpace(m.maps()["hosts"]), "\n") {
		_, fl, _ := strings.Cut(ln, " ")
		for _, c := range fl {
			written[c] = true
		}
		if got := mergeFlags(fl, ""); got != fl {
			t.Errorf("mergeFlags(%q, \"\") = %q: a flag was dropped", fl, got)
		}
	}
	if len(written) < 10 {
		t.Fatalf("the fixture writes only %d flags; it must set every property of a host", len(written))
	}
	for c := range written {
		if !strings.ContainsRune(hostFlags, c) {
			t.Errorf("hostFlags %q lacks the flag %q that maps() writes", hostFlags, string(c))
		}
	}
}
