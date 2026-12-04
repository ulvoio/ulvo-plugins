package main

import (
	"context"
	"testing"

	"github.com/podos-org/podos-plugins/cloudflare/fakecf"
	"github.com/podos-org/podos-plugins/sdk"
)

// Round 14c, decision B: a host sent with keep (its tls is not auto) never gets
// anything made, and a record of ours that exists for it is never deleted.

func (e *env) convergeKeep(addr string, auto, keep []string) []sdk.EdgeAnswer {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID, Address: addr}
	for _, h := range keep {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod", Keep: true})
	}
	for _, h := range auto {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"})
	}
	res, err := e.core.EdgeConverge(context.Background(), req)
	if err != nil {
		e.t.Fatalf("converge: %v", err)
	}
	return res.Hosts
}

func answerFor(t *testing.T, as []sdk.EdgeAnswer, host string) sdk.EdgeAnswer {
	t.Helper()
	for _, a := range as {
		if a.Host == host {
			return a
		}
	}
	t.Fatalf("no answer for %s in %+v", host, as)
	return sdk.EdgeAnswer{}
}

func TestKeepHostKeepsItsRecordAndMovesItWithTheAddress(t *testing.T) {
	e := offEnv(t)
	e.convergeAt(serverAddr, "app.example.com")
	e.convergeAt(serverAddr, "app.example.com") // proxied now
	r, _ := e.recordOf("example.com", "app.example.com", "A")
	e.fake.Patch(r.ID, func(r *fakecf.Record) { r.Proxied = false })
	e.fake.ResetCalls()
	got := e.convergeKeep(serverAddr, nil, []string{"app.example.com"})
	if a := answerFor(t, got, "app.example.com"); a.Kind != sdk.EdgeKindDirect || a.Detail != detailOurs {
		t.Fatalf("%+v", a)
	}
	if e.writes() != 0 {
		t.Fatalf("a settled keep host wrote: %+v", e.fake.Calls())
	}
	// The address changed: content and comment move, never the cloud, nothing is deleted.
	got = e.convergeKeep("203.0.113.99", nil, []string{"app.example.com"})
	r, ok := e.recordOf("example.com", "app.example.com", "A")
	if !ok || r.Content != "203.0.113.99" || r.Comment != ourMark+":203.0.113.99" || r.Proxied {
		t.Fatalf("after the move: %+v", r)
	}
	if answerFor(t, got, "app.example.com").Kind != sdk.EdgeKindDirect {
		t.Fatalf("%+v", got)
	}
	// Back to auto: the same record, no new one.
	n := len(e.fake.Records("example.com"))
	got = e.convergeAt("203.0.113.99", "app.example.com")
	if answerFor(t, got, "app.example.com").Kind != sdk.EdgeKindDirect || len(e.fake.Records("example.com")) != n {
		t.Fatalf("auto again: %+v", got)
	}
	// And it goes when the host leaves the request, as before.
	e.convergeAt("203.0.113.99")
	if _, ok := e.recordOf("example.com", "app.example.com", "A"); ok {
		t.Fatal("a host that left kept its record")
	}
}

func TestKeepHostWithNoRecordMakesNone(t *testing.T) {
	e := offEnv(t)
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "hand.example.com", Content: "192.0.2.7"})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "theirs.example.com", Content: serverAddr,
		Comment: "podos:" + testServerID + ":other-conn:" + serverAddr})
	before := e.fake.Records("example.com")
	got := e.convergeKeep(serverAddr, nil, []string{"new.example.com", "hand.example.com", "theirs.example.com", "x.nowhere.test", "*.example.com"})
	for _, h := range []string{"new.example.com", "hand.example.com", "theirs.example.com", "x.nowhere.test", "*.example.com"} {
		if a := answerFor(t, got, h); a.Kind != sdk.EdgeKindOutside {
			t.Fatalf("%s: %+v", h, a)
		}
	}
	if e.writes() != 0 || len(e.fake.Records("example.com")) != len(before) {
		t.Fatalf("a keep host changed something: %+v", e.fake.Calls())
	}
}

func TestKeepFailureNeverDeletesTheRecord(t *testing.T) {
	e := offEnv(t)
	e.convergeAt(serverAddr, "app.example.com")
	e.convergeAt(serverAddr, "app.example.com")
	e.fake.Deny(fakecf.PermDNS, true) // the list is refused
	got := e.convergeKeep(serverAddr, nil, []string{"app.example.com"})
	if a := answerFor(t, got, "app.example.com"); a.Kind == sdk.EdgeKindProxied || a.Kind == sdk.EdgeKindDirect {
		t.Fatalf("%+v", a)
	}
	e.fake.Deny(fakecf.PermDNS, false)
	e.fake.Throttle(1) // the first call fails: the converge fails as a whole
	if _, err := e.core.EdgeConverge(context.Background(), sdk.EdgeRequest{ServerID: testServerID, Address: serverAddr,
		Hosts: []sdk.EdgeHost{{Host: "app.example.com", Keep: true}}}); err == nil {
		t.Log("the throttled converge did not fail (retried inside)")
	}
	if _, ok := e.recordOf("example.com", "app.example.com", "A"); !ok {
		t.Fatal("a failure deleted the record")
	}
	// A moved address that cannot be written leaves the old record, answered as ours.
	e.fake.Throttle(0)
	got = e.convergeKeep("203.0.113.50", nil, []string{"app.example.com"})
	if _, ok := e.recordOf("example.com", "app.example.com", "A"); !ok || answerFor(t, got, "app.example.com").Kind == "" {
		t.Fatalf("%+v", got)
	}
}

func TestKeepHostMakesNoExtraCallsAtRest(t *testing.T) {
	e := offEnv(t)
	e.convergeAt(serverAddr, "app.example.com")
	e.convergeAt(serverAddr, "app.example.com")
	e.fake.ResetCalls()
	e.convergeKeep(serverAddr, nil, []string{"app.example.com", "new.example.com"})
	// One list of the zone and nothing else: no settings read for a keep host.
	if n := e.fake.CallCount(); n != 1 {
		t.Fatalf("%d calls: %+v", n, e.fake.Calls())
	}
}

// With the tunnel on a keep host gets nothing: not in the tunnel, no CNAME, and
// the answer is outside; a host that was auto loses its route and CNAME as any
// host that left (unchanged for users).
func TestKeepHostOnATunnelGetsNothing(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.converge("a.example.com") // pending: the route and record were just made
	got := e.converge("a.example.com")
	if answerFor(t, got, "a.example.com").Kind != sdk.EdgeKindEdge {
		t.Fatalf("%+v", got)
	}
	got = e.convergeKeep("", nil, []string{"a.example.com"})
	if a := answerFor(t, got, "a.example.com"); a.Kind != sdk.EdgeKindOutside {
		t.Fatalf("%+v", a)
	}
	for _, r := range e.fake.Records("example.com") {
		if r.Name == "a.example.com" {
			t.Fatalf("a record was kept on a tunnel connection: %+v", r)
		}
	}
}
