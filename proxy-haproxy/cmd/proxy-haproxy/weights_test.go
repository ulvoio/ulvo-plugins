package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// weightModel is one route r1 with the backends addrA and addrB and these weights.
func weightModel(t *testing.T, wa, wb int) *model {
	t.Helper()
	tb := sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Limits: testLimits(), Routes: []sdk.ProxyRoute{{
		ID: "r1", Host: "r1.example.com", Path: "/",
		Backends: []sdk.ProxyBackend{{Addr: addrA, Weight: wa}, {Addr: addrB, Weight: wb}}}}}
	return mustParse(t, tb)
}

func routeText(m *model) string {
	return m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).Backends
}

// Equal weights, whatever they are, give the lines of a table without weights.
func TestWeightsEqualGiveTodaysConfiguration(t *testing.T) {
	const golden = "backend r_r1 from routes\n    server " + addrA + " " + addrA + "\n    server " + addrB + " " + addrB + "\n\n"
	for _, w := range [][2]int{{0, 0}, {1, 1}, {7, 7}} {
		if got := routeText(weightModel(t, w[0], w[1])); !strings.HasSuffix(got, golden) {
			t.Errorf("weights %v: %q", w, got)
		}
	}
}

func TestWeightsAreInTheConfiguration(t *testing.T) {
	got := routeText(weightModel(t, 1, 3))
	if !strings.Contains(got, "server "+addrA+" "+addrA+"\n") || !strings.Contains(got, "server "+addrB+" "+addrB+" weight 3\n") {
		t.Errorf("%q", got)
	}
}

func TestWeightsOutsideRangeRefused(t *testing.T) {
	for _, w := range [][2]int{{1, 257}, {-1, 1}} {
		tb := sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Limits: testLimits(), Routes: []sdk.ProxyRoute{{
			ID: "r1", Host: "r1.example.com", Path: "/",
			Backends: []sdk.ProxyBackend{{Addr: addrA, Weight: w[0]}, {Addr: addrB, Weight: w[1]}}}}}
		if _, err := parse(tb); err == nil {
			t.Errorf("weights %v are accepted", w)
		}
	}
}

// A new server carries its weight; a changed weight is one runtime command with
// no reload; equal weights send exactly the commands of a table without them.
func TestWeightsAtRuntime(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB)
	p := leaveProxy(t, rc)
	if err := p.pushRuntime(snap(weightModel(t, 1, 1)), snap(weightModel(t, 1, 3))); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.cmds, "set server "+srvB+" weight 3") {
		t.Errorf("commands %q", f.cmds)
	}
	if f.count("set server r_r1/"+addrA+" weight") != 0 {
		t.Errorf("the unchanged server got a weight: %q", f.cmds)
	}
	f.mu.Lock()
	f.cmds = nil
	f.mu.Unlock()
	if err := p.pushRuntime(snap(weightModel(t, 1, 3)), snap(weightModel(t, 3, 1))); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"set server r_r1/" + addrA + " weight 3", "set server " + srvB + " weight 1"} {
		if !slices.Contains(f.cmds, c) {
			t.Errorf("no %q in %q", c, f.cmds)
		}
	}
	// all equal again: both servers go back to 1
	f.mu.Lock()
	f.cmds = nil
	f.mu.Unlock()
	if err := p.pushRuntime(snap(weightModel(t, 3, 1)), snap(weightModel(t, 5, 5))); err != nil {
		t.Fatal(err)
	}
	if f.count("set server r_r1/"+addrA+" weight 1") != 1 || f.count("set server "+srvB+" weight") != 0 {
		t.Errorf("commands %q", f.cmds)
	}
	// a new server with a weight
	f.mu.Lock()
	f.cmds = nil
	f.mu.Unlock()
	one := weightModel(t, 1, 1)
	one.Routes["r1"] = func() route { r := one.Routes["r1"]; r.Backends = r.Backends[:1]; return r }()
	if err := p.pushRuntime(snap(one), snap(weightModel(t, 1, 3))); err != nil {
		t.Fatal(err)
	}
	if f.count("add server "+srvB+" "+addrB+" weight 3") != 1 {
		t.Errorf("commands %q", f.cmds)
	}
}

// A server that left while it held a connection comes back with the weight of
// the new table.
func TestWeightsOfARevivedServer(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	both, onlyA := weightModel(t, 1, 3), weightModel(t, 1, 1)
	onlyA.Routes["r1"] = func() route { r := onlyA.Routes["r1"]; r.Backends = r.Backends[:1]; return r }()
	if err := p.pushRuntime(snap(both), snap(onlyA)); err != nil {
		t.Fatal(err)
	}
	if err := p.pushRuntime(snap(onlyA), snap(weightModel(t, 1, 2))); err != nil {
		t.Fatal(err)
	}
	if f.count("set server "+srvB+" weight 2") != 1 || f.count("add server") != 0 {
		t.Errorf("commands %q", f.cmds)
	}
}
