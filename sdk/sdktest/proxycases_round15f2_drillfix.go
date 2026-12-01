package sdktest

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Cases of the drill fix of round 15f-2 (PROTOCOL.md 13.13).

// --- rules2_secret_rotation_in_force ---

// caseRules2SecretRotationInForce: the answer of an apply that changes a
// password record is given when the new record is in force: the very next
// request with the old password is 401 and with the new one 200, for 30
// rotations of the key and the password in a row. Each rotation is asked from
// a client of its own (the lock counts a failure of the old password).
func caseRules2SecretRotationInForce(t *testing.T, f *pfx) {
	if runtime.GOOS != "linux" {
		t.Skip("rules2_secret_rotation_in_force needs Linux: a source address of 127.0.0.0/8 for each rotation")
	}
	const rotations = 30
	r := newR2(t, f, "password")
	fx := newAuthFix("/rot", "alice")
	user := fx.user(0)
	build := func(a authFix) sdk.ProxyTable {
		return r.table(plainPWTable([]authFix{a}, func(bk *ruleBackends) []sdk.ProxyRoute {
			return []sdk.ProxyRoute{plainAuth(bk.route("r-rot", plainPW, "/rot", "a"), a)}
		}))
	}
	r.apply(build(fx))
	if g := r.get("http", plainPW, "/rot", peerIP(42, 0), "Authorization", fx.auth(user)); g.status != 200 {
		t.Fatalf("the first password answers %d, want 200", g.status)
	}
	for i := 1; i <= rotations; i++ {
		next := fx.rotated()
		r.apply(build(next))
		peer := peerIP(42, i)
		if g := r.get("http", plainPW, "/rot", peer, "Authorization", fx.auth(user)); g.status != 401 {
			t.Fatalf("rotation %d: the old password answers %d right after the apply, want 401", i, g.status)
		}
		if g := r.get("http", plainPW, "/rot", peer, "Authorization", next.auth(user)); g.status != 200 {
			t.Fatalf("rotation %d: the new password answers %d right after the apply, want 200", i, g.status)
		}
		fx = next
	}
}

// --- rules2_zones_full_rate ---

// caseRules2ZonesFullRate: 60,000 distinct clients each ask once a route with a
// rate of 10 a minute: more counters than any rate table holds (nginx's rate_m
// of 4 MiB, HAProxy's st_rate_m of 24,576 entries), so the table is full and
// evicts its oldest counters. Every request is answered (200: the counter is
// written, or counted again from zero; 503 only where a counter cannot be
// tracked), and the status names `rate` in zones_full (13.13). Before the
// flood it names nothing.
func caseRules2ZonesFullRate(t *testing.T, f *pfx) {
	if testing.Short() {
		t.Skip("rules2_zones_full_rate sends 60,000 requests (skipped under -short)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("rules2_zones_full_rate needs Linux: 60,000 source addresses of 127.0.0.0/8")
	}
	const clients = 60000
	r := newR2(t, f, "rate")
	r.apply(f.table([]sdk.ProxyHost{plainHost(rateHost)},
		withRate(r.bk.route("r-flood", rateHost, "/flood", "a"), rid("flood"), 10, 60)))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if st, err := f.core.ProxyStatus(ctx); err != nil || len(st.ZonesFull) != 0 {
		t.Fatalf("before the flood: zones_full %v, error %v, want none", st.ZonesFull, err)
	}
	var next, bad, ok atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= clients {
					return
				}
				resp, _, err := r.rr.exchange(t, rq("", "", "http", rateHost, "/flood", pathrule.VectorWant{}).peer(peerIP(43, i)))
				switch {
				case err != nil || (resp.StatusCode != 200 && resp.StatusCode != 503):
					bad.Add(1)
				case resp.StatusCode == 200:
					ok.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	t.Logf("%d clients: %d answered 200, %d other", clients, ok.Load(), bad.Load())
	if n := bad.Load(); n > 0 {
		t.Fatalf("%d of %d first requests of a rate of 10 a minute were not answered 200 or 503", n, clients)
	}
	// a fresh deadline: the flood takes longer than 10 s under -race
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	st, err := f.core.ProxyStatus(ctx2)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st.ZonesFull, "rate") {
		t.Errorf("after %d distinct clients zones_full is %v, want it to name %q", clients, st.ZonesFull, "rate")
	}
}
