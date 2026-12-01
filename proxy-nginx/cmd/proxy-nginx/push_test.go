package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// fakeCtl is nginx's control socket with dictionaries of a size: a set that does
// not fit is refused with a 507 after the entries before it went in (as njs's
// ctl does), and failSet makes the n-th set call fail the same way.
type fakeCtl struct {
	zones    map[string]map[string]string
	capacity map[string]int
	log      []string // "set routes", "del hosts": the calls in order
	sets     int
	failSet  int // the n-th set call (1 based) is refused; 0 never
}

func newFakeCtl(routesCap, hostsCap int) *fakeCtl {
	return &fakeCtl{zones: map[string]map[string]string{"routes": {}, "hosts": {}, "certs": {}},
		capacity: map[string]int{"routes": routesCap, "hosts": hostsCap, "certs": 1 << 30}}
}

func (f *fakeCtl) used(z string) int {
	n := 0
	for k, v := range f.zones[z] {
		n += entryCost(k, v)
	}
	return n
}

func (f *fakeCtl) post(b setBody) error {
	if len(b.Set) > 0 {
		f.sets++
		f.log = append(f.log, "set "+b.Z)
		failing := f.failSet == f.sets
		for i, k := range slices.Sorted(maps.Keys(b.Set)) {
			if failing && i > 0 {
				return errors.New("control HTTP 507")
			}
			old, had := f.zones[b.Z][k]
			if f.used(b.Z)-btoi(had)*entryCost(k, old)+entryCost(k, b.Set[k]) > f.capacity[b.Z] {
				return errors.New("control HTTP 507: no memory")
			}
			f.zones[b.Z][k] = b.Set[k]
		}
		if failing {
			return errors.New("control HTTP 507")
		}
	}
	if len(b.Del) > 0 {
		f.log = append(f.log, "del "+b.Z)
		for _, k := range b.Del {
			delete(f.zones[b.Z], k)
		}
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (f *fakeCtl) get(path string) ([]byte, error) {
	if path != "/zones" {
		return nil, fmt.Errorf("no %s", path)
	}
	type zone struct {
		Items int `json:"items"`
		Free  int `json:"free"`
	}
	out := map[string]zone{}
	for z := range f.zones {
		out[z] = zone{len(f.zones[z]), f.capacity[z] - f.used(z)}
	}
	return json.Marshal(out)
}

func (f *fakeCtl) snapshot() map[string]map[string]string {
	out := map[string]map[string]string{}
	for z, m := range f.zones {
		out[z] = maps.Clone(m)
	}
	return out
}

func pushTestTable(hosts []sdk.ProxyHost, routes []sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		OperationID: "t", Generation: 1, DaemonBackend: "127.0.0.1:9",
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts: hosts, Routes: routes,
	}
}

func pushTable(t *testing.T, routes ...sdk.ProxyRoute) (state, []string) {
	t.Helper()
	tbl := pushTestTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off", Guarded: true}}, routes)
	w, ids, _, err := wanted(tbl)
	if err != nil {
		t.Fatal(err)
	}
	return w, ids
}

func route(id, path string, exact bool, deny ...string) sdk.ProxyRoute {
	return sdk.ProxyRoute{ID: id, Host: "shop.test", Path: path, Exact: exact, Deny: deny, Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:9"}}}
}

func newPushProxy(f *fakeCtl) *proxy { return &proxy{ctl: f, have: newState()} }

// The order of a push is the guarantee that a change never opens a path (M5):
// every route is written before the host record, and nothing is deleted before
// the new table is whole.
func TestPushWritesRoutesThenHostsThenDeletes(t *testing.T) {
	f := newFakeCtl(1<<20, 1<<20)
	p := newPushProxy(f)
	w1, ids := pushTable(t, route("r-0", "/", false), route("r-adm", "/admin", true, "127.0.0.0/8"))
	if err := p.push(context.Background(), w1, ids, 1); err != nil {
		t.Fatal(err)
	}
	// exact becomes prefix: the host loses its flag x, a key is added and one removed
	f.log = nil
	w2, _ := pushTable(t, route("r-0", "/", false), route("r-adm", "/admin", false, "127.0.0.0/8"))
	if err := p.push(context.Background(), w2, ids, 2); err != nil {
		t.Fatal(err)
	}
	want := []string{"set routes", "set hosts", "set hosts", "del routes"} // routes, the host record, the generation, the old exact key
	if !slices.Equal(f.log, want) {
		t.Fatalf("calls %v, want %v", f.log, want)
	}
	if _, ok := f.zones["routes"]["shop.test =/admin"]; ok {
		t.Errorf("the exact key is still in the zone")
	}
	if _, ok := f.zones["routes"]["shop.test /admin"]; !ok {
		t.Errorf("the prefix key is not in the zone")
	}
}

// S7: a table that does not fit is refused before the first write.
func TestPushRefusesATableThatDoesNotFitBeforeWriting(t *testing.T) {
	f := newFakeCtl(1<<20, 1<<20)
	p := newPushProxy(f)
	old, ids := pushTable(t, route("r-0", "/", false), route("r-adm", "/admin", false, "127.0.0.0/8"))
	if err := p.push(context.Background(), old, ids, 1); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot()
	// the routes zone has room for the old table and a little
	f.capacity["routes"] = f.used("routes") + 300
	var rs []sdk.ProxyRoute
	rs = append(rs, route("r-0", "/", false), route("r-adm", "/admin", false, "127.0.0.0/8"))
	for i := range 40 {
		rs = append(rs, route(fmt.Sprintf("r-%d", i), fmt.Sprintf("/p%d", i), false))
	}
	big, _ := pushTable(t, rs...)
	f.log = nil
	err := p.push(context.Background(), big, ids, 2)
	if err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatalf("want a refusal that names the zone, got %v", err)
	}
	if len(f.log) != 0 {
		t.Errorf("the push wrote before it refused: %v", f.log)
	}
	if !maps.EqualFunc(before["routes"], f.zones["routes"], func(a, b string) bool { return a == b }) {
		t.Errorf("the routes zone changed")
	}
}

// S7: a write that fails after the preflight is undone: the old table is whole.
func TestPushUndoesAFailedWrite(t *testing.T) {
	f := newFakeCtl(1<<20, 1<<20)
	p := newPushProxy(f)
	old, ids := pushTable(t, route("r-0", "/", false), route("r-adm", "/admin", true, "127.0.0.0/8"), route("r-x", "/x/y", false))
	if err := p.push(context.Background(), old, ids, 1); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot()
	haveBefore := map[string]map[string]string{"routes": maps.Clone(p.have["routes"]), "hosts": maps.Clone(p.have["hosts"])}
	// a table that changes a value, adds a key, makes the host deeper and drops the flag x
	next, _ := pushTable(t, route("r-0", "/", false), route("r-adm", "/admin", false, "127.0.0.0/8"), route("r-x", "/x/y/z", false), route("r-new", "/new", false))
	f.log, f.sets = nil, 0
	f.failSet = 2 // the routes went in; the host record is refused
	err := p.push(context.Background(), next, ids, 2)
	if err == nil || !strings.Contains(err.Error(), "507") {
		t.Fatalf("want the 507, got %v", err)
	}
	if strings.Contains(err.Error(), "could not be put back") {
		t.Fatalf("the undo failed: %v", err)
	}
	for _, z := range []string{"routes", "hosts"} {
		if !maps.Equal(before[z], f.zones[z]) {
			t.Errorf("the %s zone is not the old one after the undo:\n got %v\nwant %v", z, f.zones[z], before[z])
		}
		if !maps.Equal(haveBefore[z], p.have[z]) {
			t.Errorf("what the adapter believes of the %s zone is not the old one", z)
		}
	}
	// and the next push, with room again, completes
	f.failSet = 0
	if err := p.push(context.Background(), next, ids, 2); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.zones["routes"]["shop.test /new"]; !ok {
		t.Errorf("the retry did not load the table")
	}
}

// The depth of the walk is the host's deepest route, with the routes of every host.
func TestWantedHostDepth(t *testing.T) {
	tbl := pushTestTable([]sdk.ProxyHost{{Host: "a.test", TLS: "off"}, {Host: "b.test", TLS: "off"}, {Host: "*.c.test", TLS: "off"}},
		[]sdk.ProxyRoute{
			{ID: "1", Host: "a.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:9"}}},
			{ID: "2", Host: "a.test", Path: "/x/y/z", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:9"}}},
			{ID: "3", Host: "b.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:9"}}},
			{ID: "4", Host: "*.c.test", Path: "/p/q", Exact: true, Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:9"}}},
		})
	w, _, _, err := wanted(tbl)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"a.test": 3, "b.test": 0, "*.c.test": 2} {
		var r hostRec
		if err := json.Unmarshal([]byte(w["hosts"][host]), &r); err != nil {
			t.Fatal(err)
		}
		if r.D != want {
			t.Errorf("%s: depth %d, want %d (%s)", host, r.D, want, w["hosts"][host])
		}
	}
	if !strings.Contains(w["hosts"]["b.test"], `"d":0`) {
		t.Errorf("a depth of 0 must be written (a record without it is walked in full): %s", w["hosts"]["b.test"])
	}
}

// S3: the plugin works out the default headers a rule named.
func TestWantedNamesTheDefaultsTheRuleChanges(t *testing.T) {
	r := route("r-1", "/", false)
	r.ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{{"X-Frame-Options", "DENY"}}, Add: [][2]string{{"Referrer-Policy", "x"}}, Remove: []string{"x-content-type-options"}}
	r.NoDefaultHeaders = nil // the core did not list them
	w, _ := pushTable(t, r)
	var rec routeRec
	if err := json.Unmarshal([]byte(w["routes"]["shop.test "]), &rec); err != nil {
		t.Fatal(err)
	}
	// bits: x-content-type-options 0, x-frame-options 1, referrer-policy 2
	if rec.ND != 1<<0|1<<1|1<<2 {
		t.Errorf("nd = %b, want the bits of x-content-type-options, x-frame-options and referrer-policy", rec.ND)
	}
}
