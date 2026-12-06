package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

func wakeTable(routes ...sdk.ProxyRoute) sdk.ProxyTable {
	return testTable([]sdk.ProxyHost{{Host: "a.example.test", TLS: "off"}}, routes)
}

// The wake flag of the record: no backend and Wake, a good id, no daemon route.
func TestWakeFlagOfTheRecord(t *testing.T) {
	sleeping := sdk.ProxyRoute{ID: "r-0123456789abcdef", Host: "a.example.test", Path: "/", Wake: true, WakeSeconds: 20, WakeGroup: "p1"}
	awake := sleeping
	awake.ID, awake.Path = "r-1", "/a"
	awake.Backends = []sdk.ProxyBackend{{Addr: "10.0.0.2:80", Weight: 1}}
	odd := sleeping
	odd.ID, odd.Path = "r a\r\nb", "/odd"
	daemon := sleeping
	daemon.ID, daemon.Path, daemon.ToDaemon = "r-2", "/d", "server"
	plain := sleeping
	plain.ID, plain.Path, plain.Wake = "r-3", "/p", false
	w, _, _, err := wanted(wakeTable(sleeping, awake, odd, daemon, plain))
	if err != nil {
		t.Fatal(err)
	}
	has := func(key string) bool {
		var r routeRec
		raw, ok := w["routes"][key]
		if !ok {
			t.Fatalf("no record for %q in %v", key, w["routes"])
		}
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		return r.WK
	}
	for key, wk := range map[string]bool{"a.example.test ": true, "a.example.test /a": false, "a.example.test /odd": false, "a.example.test /d": false, "a.example.test /p": false} {
		if got := has(key); got != wk {
			t.Errorf("%q: wk %v, want %v", key, got, wk)
		}
	}
}

// The hub's view: the routes that may be woken and the ones that have backends,
// the seconds resolved and capped.
func TestWakeRoutesForTheHub(t *testing.T) {
	m := wakeRoutes(wakeTable(
		sdk.ProxyRoute{ID: "r-a", Host: "a.example.test", Wake: true, WakeGroup: "g"},
		sdk.ProxyRoute{ID: "r-b", Host: "a.example.test", Path: "/b", Wake: true, WakeSeconds: 99999},
		sdk.ProxyRoute{ID: "r-c", Host: "a.example.test", Path: "/c", Backends: []sdk.ProxyBackend{{Addr: "10.0.0.2:80"}}},
		sdk.ProxyRoute{ID: "r-d", Host: "a.example.test", Path: "/d"},
		sdk.ProxyRoute{ID: "r-e", Host: "a.example.test", Path: "/e", Wake: true, ToDaemon: "server"},
	))
	if len(m) != 3 {
		t.Fatalf("%v", m)
	}
	if a := m["r-a"]; !a.Wake || a.Seconds != sdk.DefaultWakeSeconds || a.Group != "g" {
		t.Errorf("r-a %+v", a)
	}
	if b := m["r-b"]; b.Seconds != maxWakeSeconds {
		t.Errorf("r-b %+v", b)
	}
	if c := m["r-c"]; c.Wake || len(c.Backends) != 1 {
		t.Errorf("r-c %+v", c)
	}
}

// The configuration has the hold: one location for each tier, the hub's socket
// in the plugin's directory with no body and no visitor headers, and a read
// timeout of the protocol's longest wake plus 3 s.
func TestWakeLocationsInTheConfiguration(t *testing.T) {
	ls := []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true}}
	c, err := confFor("/d", "/m.so", ls, wakeTable(sdk.ProxyRoute{ID: "r-a", Host: "a.example.test", Wake: true, WakeSeconds: 45}))
	if err != nil {
		t.Fatal(err)
	}
	txt := c.text()
	if n := strings.Count(txt, "location = /.ulvo-tier/w"); n != 2*len(bodyTiers)*len(timeTiers) {
		t.Errorf("%d wake tier locations, want %d (two servers)", n, 2*len(bodyTiers)*len(timeTiers))
	}
	for _, want := range []string{
		"proxy_pass http://unix:/d/wake.sock:/wake?id=$rid;", "proxy_pass_request_body off;", "proxy_pass_request_headers off;",
		"proxy_read_timeout 603s;", "auth_request /.ulvo-wake;", "auth_request_set $wb $wake_addr;", "proxy_pass http://$wb$up_uri;",
		"location = /.ulvo-wake {\n      internal;",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	// the backstop does not depend on the table: a longer wake needs no reload
	c2, _ := confFor("/d", "/m.so", ls, wakeTable(sdk.ProxyRoute{ID: "r-a", Host: "a.example.test", Wake: true, WakeSeconds: 300}))
	if c2.text() != txt {
		t.Error("a different wake_seconds changes the configuration text")
	}
	// no sleeping route: none of the hold's locations (their memory is not paid)
	c3, _ := confFor("/d", "/m.so", ls, wakeTable(sdk.ProxyRoute{ID: "r-a", Host: "a.example.test"}))
	if t3 := c3.text(); strings.Contains(t3, "/.ulvo-tier/w") || strings.Contains(t3, "location = /.ulvo-wake") || strings.Contains(t3, "auth_request") {
		t.Error("the hold's locations are in a configuration without a sleeping route")
	}
}
