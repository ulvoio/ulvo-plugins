package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 11a: the hold of a sleeping route. These tests read the map and the
// configuration; wake_rig_test.go runs the REAL Lua and the REAL rules on a
// real HAProxy against a fake hub.

func wakeTable(routes ...sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		DaemonBackend: "10.90.0.1:7891", Limits: testLimits(),
		Hosts:  []sdk.ProxyHost{{Host: "app.example.com", TLS: "off"}},
		Routes: routes,
	}
}

func wakeRoute(id, path string, wake bool, secs int, backends ...string) sdk.ProxyRoute {
	r := sdk.ProxyRoute{ID: id, Host: "app.example.com", Path: path, Wake: wake, WakeSeconds: secs}
	for _, b := range backends {
		r.Backends = append(r.Backends, sdk.ProxyBackend{Addr: b})
	}
	return r
}

func TestWakeMapFollowsTheBackends(t *testing.T) {
	m := mustParse(t, wakeTable(
		wakeRoute("sleeps", "/a/", true, 0),                   // wake, no backend: held, 30 s
		wakeRoute("sleeps2", "/b/", true, 12),                 // its own wait
		wakeRoute("awake", "/c/", true, 0, "10.88.0.2:8080"),  // wake flag, but a backend: served
		wakeRoute("plain", "/d/", false, 0, "10.88.0.3:8080"), // no wake
		wakeRoute("nobackend", "/e/", false, 0),               // no wake, no backend: 503 as before
	))
	got := m.maps()["wake"]
	if got != "sleeps 30;\nsleeps2 12;\n" {
		t.Errorf("wake.map = %q", got)
	}
	// the hub gets the table's flag as sent, with the backends it can release to
	hr := hubRoutes(m)
	if !hr["sleeps"].Wake || hr["sleeps"].Seconds != 30 || len(hr["sleeps"].Backends) != 0 {
		t.Errorf("hub route sleeps: %+v", hr["sleeps"])
	}
	if !hr["awake"].Wake || !slices.Equal(hr["awake"].Backends, []string{"10.88.0.2:8080"}) {
		t.Errorf("hub route awake: %+v", hr["awake"])
	}
	if _, ok := hr["nobackend"]; ok {
		t.Errorf("a route with neither wake nor backend is told to the hub")
	}
	if !slices.Equal(wakeIDsOf(m), []string{"awake", "sleeps", "sleeps2"}) {
		t.Errorf("wake ids %v", wakeIDsOf(m))
	}
	// woken: the line is gone from the map (the final form of the next push)
	m2 := mustParse(t, wakeTable(wakeRoute("sleeps", "/a/", true, 0, "10.88.0.9:8080")))
	if m2.maps()["wake"] != "" {
		t.Errorf("a route with a backend has a wake line: %q", m2.maps()["wake"])
	}
	if !slices.Contains(perIDMaps, "wake") {
		t.Errorf("wake is not a per-id map: it would not be pushed")
	}
}

// The group travels in the map value in hex, next to the seconds, and the
// parked count of `ulvo wake` is read as id=n lines.
func TestWakeRecordAndHeldCount(t *testing.T) {
	r := wakeRoute("g1", "/a/", true, 12)
	r.WakeGroup = "proj one;x"
	m := mustParse(t, wakeTable(r))
	if got := m.maps()["wake"]; got != "g1 12;"+fmt.Sprintf("%x", "proj one;x")+"\n" {
		t.Errorf("wake.map = %q", got)
	}
	if wakeRecord(30, "") != "30;" {
		t.Errorf("no group: %q", wakeRecord(30, ""))
	}
	got := parseWakeHeld("a=3\nb-1=12\nbad\nc=x\nd=0\n=4\n")
	if len(got) != 2 || got["a"] != 3 || got["b-1"] != 12 {
		t.Errorf("held %v", got)
	}
}

func TestWakeTableRefusals(t *testing.T) {
	for name, rt := range map[string]sdk.ProxyRoute{
		"seconds negative": wakeRoute("a", "/", true, -1),
		"seconds too long": wakeRoute("a", "/", true, maxWakeSeconds+1),
		"wake and daemon":  {ID: "a", Host: "app.example.com", Path: "/", Wake: true, ToDaemon: "server"},
	} {
		if _, err := parse(wakeTable(rt)); err == nil {
			t.Errorf("%s: the table was accepted", name)
		}
	}
	// a route that parse closes (a rule that does not fit) is never held
	rt := wakeRoute("a", "/", true, 0)
	rt.Rewrite = "relative/path"
	m := mustParse(t, wakeTable(rt))
	if len(m.Refused) != 1 || m.Routes["a"].Wake || m.Routes["a"].WakeSent || m.maps()["wake"] != "" {
		t.Errorf("a closed route is held: refused %v, route %+v", m.Refused, m.Routes["a"])
	}
}

func TestWakeRulesAreAfterTheBusyCheckAndBeforeTheBackend(t *testing.T) {
	m := mustParse(t, wakeTable(wakeRoute("sleeps", "/", true, 0)))
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	cfg := m.text(l, testListeners(), true).cfg()
	for _, want := range []string{
		"httpclient.retries 0",
		"http-request set-var(txn.wks) var(txn.id),map_str(/run/p/cfg/m/wake.map)",
		`http-request set-var(txn.wkd) str("unix@/run/p/wake.sock") if { var(txn.wks) -m found }`,
		"http-request lua.ulvo_wake if { var(txn.wks) -m found }",
		`http-request return status 503 content-type text/plain string "service unavailable\n" hdr Retry-After 5 if { var(txn.wks) -m found } !{ var(txn.wk_ok) -m found }`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("configuration lacks %q", want)
		}
	}
	// in both public frontends: after the rules (password, rate, busy, headers), before use_backend
	for _, fe := range strings.Split(cfg, "frontend ")[1:] {
		busy := strings.Index(fe, "track-sc3")
		hold := strings.Index(fe, "lua.ulvo_wake")
		use := strings.Index(fe, "use_backend r_")
		gate := strings.Index(fe, "lua.ulvo_gate")
		if !(gate < busy && busy < hold && hold < use) {
			t.Errorf("order in %.12s: gate %d, busy %d, wake %d, use_backend %d", fe, gate, busy, hold, use)
		}
	}
	if !strings.Contains(ulvoLua, `register_action("ulvo_wake"`) || !strings.Contains(ulvoLua, "fin = deadline") {
		t.Errorf("the script lacks the action or its call timeout")
	}
	if strings.Contains(strings.ToLower(ulvoLua), "ulvo-backend") {
		t.Errorf("the script reads the hub's backend header")
	}
}

// An unknown gauge stays unknown; a count that cannot be read whole (an error,
// a reply that filled the cap) makes the gauge unknown, never a partial one.
func TestWakeGaugesUnknownStaysUnknown(t *testing.T) {
	long := strings.Repeat("a=1\n", wakeReplyCap/4+1) // longer than the cap: cut by the reader
	cases := []struct {
		name    string
		in      map[string]int
		replies []string
		rc      bool // a runtime socket at all
		want    map[string]int
	}{
		{"show stat failed", nil, []string{"w=3\n"}, true, nil},
		{"known and read", map[string]int{"a": 1}, []string{"w=3\n"}, true, map[string]int{"a": 1, "w": 3}},
		{"command errors", map[string]int{"a": 1}, nil, false, nil},
		{"reply cut at the cap", map[string]int{"a": 1}, []string{long}, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			replies := c.replies
			rc := fakeInfo(t, &replies)
			if !c.rc {
				rc = rtClient{sock: t.TempDir() + "/gone"}
			}
			p := &proxy{rc: rc, wakeIDs: []string{"w"}}
			got := p.wakeGauges(c.in)
			if (got == nil) != (c.want == nil) || len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Errorf("%s = %d, want %d", k, got[k], v)
				}
			}
		})
	}
}
