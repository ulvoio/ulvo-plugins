package main

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
)

// The timeout tier of a request: a route has the 3600 s tier only with
// max_requests (or an upgrade of such a route, or a daemon route with no
// timeout); any other route has at most 300 s, an upgrade exactly 300 s, and a
// service route with no timeout 60 s.
func TestNJSTimeTierNeverGivesTheLongTierWithoutMaxRequests(t *testing.T) {
	type row struct {
		t        int
		mx, d, u bool
		want     int
	}
	rows := []row{
		{5, false, false, false, 0}, {15, false, false, false, 1}, {60, false, false, false, 2},
		{61, false, false, false, 3}, {300, false, false, false, 3}, {0, false, false, false, 2},
		{300, true, false, false, 3},
		{301, true, false, false, 4}, {3600, true, false, false, 4}, {1800, true, false, false, 4},
		{5, true, false, true, 4}, {0, true, false, true, 4},
		// no max_requests: never the long tier, even for a wrong value or an upgrade
		{3600, false, false, false, 3}, {301, false, false, false, 3},
		// an upgrade without max_requests is the 300 s tier whatever the route's timeout
		{5, false, false, true, 3}, {300, false, false, true, 3}, {3600, false, false, true, 3}, {0, false, false, true, 3},
		// the daemon's own routes with no timeout are idle between lines
		{0, false, true, false, 4}, {5, false, true, false, 0},
	}
	var ops []njsOp
	for _, r := range rows {
		ops = append(ops, njsOp{"op": "tier", "t": r.t, "mx": r.mx, "d": r.d, "up": r.u})
	}
	out := runNJS(t, ops)
	for i, r := range rows {
		var got int
		if err := json.Unmarshal(out[i], &got); err != nil {
			t.Fatal(err)
		}
		if got != r.want {
			t.Errorf("timeout %d max_requests %v daemon %v upgrade %v: tier %d, want %d", r.t, r.mx, r.d, r.u, got, r.want)
		}
	}
}

// The generated config gives the tier of 3600 s only to the last tier
// location and the 300 s one to the tier before it; the script sends a route
// to the location of its tier (the test above), so a 3600 route and a 300 route
// end up in different ones.
func TestConfigTierLocationsCarryTheirTimeout(t *testing.T) {
	cp, err := confFor("/run/x", "/m.so", []listenSpec{{Addr: netip.MustParseAddrPort("127.0.0.1:80")}, {Addr: netip.MustParseAddrPort("127.0.0.1:443"), TLS: true}}, testTable(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	conf := cp.text()
	long := timeTiers[len(timeTiers)-1]
	plain := timeTiers[len(timeTiers)-2]
	if long != 3600 || plain != 300 {
		t.Fatalf("tiers %v", timeTiers)
	}
	for bi := range bodyTiers {
		for ti, ts := range timeTiers {
			loc := "location = /.podos-tier/" + itoa(bi) + "_" + itoa(ti) + " {"
			i := strings.Index(conf, loc)
			if i < 0 {
				t.Fatalf("no %s", loc)
			}
			end := strings.Index(conf[i:], "\n    }")
			if end < 0 {
				end = len(conf) - i
			}
			if want := "proxy_read_timeout " + itoa(ts) + "s;"; !strings.Contains(conf[i:i+end], want) {
				t.Errorf("%s lacks %q", loc, want)
			}
		}
	}
}

// A password check does one HMAC for every credential that parses: a right
// password, a wrong one, an unknown user, an empty name. The unit counts the
// calls, so a branch that skips the work for an unknown user fails here (and
// not on the wall clock).
func TestNJSPasswordCheckDoesOneHashPerCredential(t *testing.T) {
	v := loadVectors(t)
	if len(v.AuthHash) == 0 {
		t.Fatal("no auth hash vectors")
	}
	h := v.AuthHash[0]
	enc := func(user, pw string) string {
		return hx("Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw)))
	}
	cases := []struct {
		name, raw string
		ok        bool
	}{
		{"right", enc(h.User, h.Password), true},
		{"wrong password", enc(h.User, h.Password+"x"), false},
		{"unknown user", enc(h.User+"-nobody-with-a-long-name", h.Password), false},
		{"one letter name", enc("z", h.Password), false},
	}
	var ops []njsOp
	for _, c := range cases {
		ops = append(ops, njsOp{"op": "hashcalls", "raw": c.raw, "key": h.Key, "user": h.User, "hash": h.Hash})
	}
	out := runNJS(t, ops)
	for i, c := range cases {
		var got struct {
			Calls int
			Kind  string
			Ok    *bool
		}
		if err := json.Unmarshal(out[i], &got); err != nil {
			t.Fatal(err)
		}
		if got.Kind != "ok" || got.Calls != 1 || got.Ok == nil || *got.Ok != c.ok {
			t.Errorf("%s: kind %s, %d hash calls, ok %v; want ok credentials, 1 call, ok %v", c.name, got.Kind, got.Calls, got.Ok, c.ok)
		}
	}
}

// anyBasic looks at every element of a comma-joined value, as pathrule.HasBasic.
func TestNJSAnyBasicEqualsPathruleHasBasic(t *testing.T) {
	in := []string{
		"", "Basic dGVzdDp0ZXN0", "basic dGVzdDp0ZXN0", "Bearer abc", "Bearer abc, Basic dGVzdDp0ZXN0",
		"Digest a=b, Bearer x", "Bearer x,basic abc", "Basicx abc", "Bearer \"Basic x\"", " Basic abc", "Negotiate x, Basic",
	}
	var ops []njsOp
	for _, s := range in {
		ops = append(ops, njsOp{"op": "anybasic", "raw": hx(s)})
	}
	out := runNJS(t, ops)
	for i, s := range in {
		var got bool
		if err := json.Unmarshal(out[i], &got); err != nil {
			t.Fatal(err)
		}
		if want := pathrule.HasBasic(s); got != want {
			t.Errorf("%q: njs %v, pathrule %v", s, got, want)
		}
	}
}

func TestNamesFullMapsZonesAndSortsThem(t *testing.T) {
	got := namesFull(map[string]int{"authfail": 0, "rate_s": 5, "rate_m": 0, "busy": 3, "routes": 0}, []string{"busy"})
	if want := "authfail,busy,rate,routes"; strings.Join(got, ",") != want {
		t.Errorf("got %v, want %s", got, want)
	}
	if got := namesFull(map[string]int{"authfail": 2, "rate_s": 1}, nil); got != nil {
		t.Errorf("free zones named %v", got)
	}
}

// max_requests above 100 gives no long tier, not even to an upgrade (the contract:
// 1 to 100); 100 does.
func TestNJSTimeTierLongOnlyForMaxRequestsUpTo100(t *testing.T) {
	rows := []struct {
		n    int
		up   bool
		want int
	}{{1, true, 4}, {100, true, 4}, {101, true, 3}, {10000, true, 3}, {100, false, 2}}
	var ops []njsOp
	for _, r := range rows {
		ops = append(ops, njsOp{"op": "tier", "t": 0, "mx": map[string]int{"n": r.n}, "up": r.up})
	}
	out := runNJS(t, ops)
	for i, r := range rows {
		var got int
		if err := json.Unmarshal(out[i], &got); err != nil {
			t.Fatal(err)
		}
		if got != r.want {
			t.Errorf("max_requests %d upgrade %v: tier %d, want %d", r.n, r.up, got, r.want)
		}
	}
}
