//go:build linux

package proxyhaproxy_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-2, drill fix, finding 5: the answer of apply is given when the new
// password record is in force for every new request. After each of 200
// rotations the very next request with the old password is 401 and with the
// new one 200. (13.13, "Secrets".)
func TestLocalRotatedPasswordIsInForceWhenApplyReturns(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rid := "a-0123456789abcdef"
	mk := func(pw string) sdk.ProxyTable {
		r := route("r-pw", "/pw", addr)
		r.Auth = rid
		return g.table([]sdk.ProxyAuthRecord{record(rid, key, "alice", pw)}, route("r-root", "/", addr), r)
	}
	pw := "pw-0"
	g.apply(mk(pw))
	var worst time.Duration
	for i := 1; i <= 200; i++ {
		old := pw
		pw = fmt.Sprintf("pw-%d", i)
		src := fmt.Sprintf("127.9.0.%d", i) // a client of its own: the lock counts the old password's failure
		t0 := time.Now()
		g.apply(mk(pw))
		if d := time.Since(t0); d > worst {
			worst = d
		}
		if code, _ := g.getFrom(src, "/pw", "Authorization", basicOf("alice", old)); code != 401 {
			t.Fatalf("rotation %d: the old password answers %d right after apply, want 401", i, code)
		}
		if code, _ := g.getFrom(src, "/pw", "Authorization", basicOf("alice", pw)); code != 200 {
			t.Fatalf("rotation %d: the new password answers %d right after apply, want 200", i, code)
		}
	}
	t.Logf("200 rotations; the slowest apply took %v", worst)
}
