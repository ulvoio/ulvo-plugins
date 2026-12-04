package main

import (
	"context"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// Only "no answer" keeps the last keys and the route; an answer that will not
// change by waiting is a refusal.
func TestConsoleProofAnswerKinds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		down     func(e *env)
		kind     string
		preserve bool
	}{
		{"401", func(e *env) { e.fake.FailAccess(401) }, sdk.EdgeKindRefused, false},
		{"403", func(e *env) { e.fake.FailAccess(403) }, sdk.EdgeKindRefused, false},
		{"404", func(e *env) { e.fake.FailAccess(404) }, sdk.EdgeKindRefused, false},
		{"502", func(e *env) { e.fake.FailAccess(502) }, sdk.EdgeKindPending, true},
		{"429", func(e *env) { e.fake.FailAccess(429) }, sdk.EdgeKindPending, true},
		{"dial error", func(e *env) { e.fake.Close() }, sdk.EdgeKindPending, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newConsoleEnv(t)
			e.mustOn("me@example.com")
			e.mustEdge()
			want := e.want()
			tc.down(e)
			e.p.mu.Lock()
			e.p.cache = cacheEntry{}
			e.p.mu.Unlock()
			// The proof alone: p.preserve is cleared again after a converge.
			e.p.mu.Lock()
			run := e.p.prepareConsole(context.Background(), &sdk.EdgeRequest{ServerID: testServerID, Console: want})
			preserved := e.p.preserve[consoleHost]
			e.p.preserve = nil
			e.p.mu.Unlock()
			a := run.ans
			if a == nil || a.Kind != tc.kind || len(a.Keys) != 0 {
				t.Fatalf("answer: %+v", a)
			}
			if tc.preserve != (a.Error != "") || preserved != tc.preserve {
				t.Fatalf("error text %q, preserve %v: %+v", a.Error, preserved, a)
			}
			if tc.name != "dial error" {
				res := e.convergeWith(want)
				if kept := len(e.routes()) == 1; kept != tc.preserve || res.Console == nil || res.Console.Kind != tc.kind {
					t.Fatalf("route kept = %v, want %v; answer %+v", kept, tc.preserve, res.Console)
				}
			}
			if tc.kind == sdk.EdgeKindRefused && (a.Detail == "" || !strings.Contains(a.Detail, rerun) || strings.Contains(a.Detail, e.fake.Token)) {
				t.Fatalf("detail: %q", a.Detail)
			}
		})
	}
}

// Rule A2: when the route or the record cannot be removed, Access stays.
func TestConsoleOffRouteStaysAccessStays(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com", "cli", "on")
	e.mustEdge()
	e.fake.FailConfigWrite(true)
	r := e.act("console", map[string]string{"state": "off", "host": consoleHost})
	if !strings.Contains(r.err, "the route and the record of "+consoleHost) || !strings.Contains(r.err, "Access applications") {
		t.Fatalf("error: %q", r.err)
	}
	if !strings.Contains(r.text(), "console off' again") {
		t.Fatalf("no hint to run it again:\n%s", r.text())
	}
	if len(e.fake.AccessApps()) == 0 || len(e.fake.AccessPolicies()) == 0 || len(e.fake.AccessTokens()) == 0 {
		t.Fatal("Access was removed while the host is routed")
	}
	if len(e.routes()) != 1 {
		t.Fatalf("routes %v", e.routes())
	}
	e.fake.FailConfigWrite(false)
	r = e.act("console", map[string]string{"state": "off", "host": consoleHost})
	if r.err != "" {
		t.Fatalf("second off: %s\n%s", r.err, r.text())
	}
	if len(e.fake.AccessApps())+len(e.fake.AccessPolicies())+len(e.fake.AccessTokens()) != 0 || len(e.routes()) != 0 || e.hasRecord(consoleHost) {
		t.Fatal("the second run did not remove everything")
	}
	if v := e.fake.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
}
