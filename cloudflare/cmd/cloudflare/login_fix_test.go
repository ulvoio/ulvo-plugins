package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Fix list row 9: one connection's prefix is never the start of another's.
func TestLoginPrefixNeverCoversAnotherConnection(t *testing.T) {
	conns := []string{"", "a", "a-login-x", "a-login", "a-login-", "project/shop", "project/shop-login-x", "a.b", "a_b", "A"}
	for _, x := range conns {
		for _, y := range conns {
			px := (&plugin{serverID: testServerID, connection: x})
			py := (&plugin{serverID: testServerID, connection: y})
			if px.tunnelName() == py.tunnelName() {
				continue // one connection under two spellings: the same tunnel too
			}
			if obj := py.loginObjectName("shop.prod.web"); strings.HasPrefix(obj, px.loginPrefix()) {
				t.Fatalf("connection %q's prefix %q covers %q's object %q", x, px.loginPrefix(), y, obj)
			}
		}
	}
}

// Row 9 against the fake: the connection "project/shop" never sweeps, removes
// or calls a leftover the objects of "project/shop-login-x" in the same
// account (before the fix its prefix was the start of theirs).
func TestLoginTwoConnectionsKeepTheirObjects(t *testing.T) {
	e := newLoginEnv(t, true)
	ctx := context.Background()
	other := &plugin{serverID: e.p.serverID, connection: e.p.connection + "-login-x"}
	name := other.loginObjectName("shop.prod.web")
	pol, err := e.p.api.createAccessPolicy(ctx, e.p.accountID, map[string]any{"name": name, "decision": "allow",
		"include": []map[string]any{{"email": map[string]any{"email": "a@example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.p.api.createAccessApp(ctx, e.p.accountID, map[string]any{"name": name, "type": "self_hosted", "domain": "other.example.com",
		"policies": []map[string]any{{"id": pol.ID, "precedence": 1}}}); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		apps, pols := e.loginObjects()
		if strings.Join(apps, ",") != name || strings.Join(pols, ",") != name {
			t.Fatalf("%s: apps %v policies %v", when, apps, pols)
		}
	}
	e.untilOn([]string{"me@example.com"})
	e.convergeLogin(nil, loginHost) // the key removed: our sweep
	check("after the sweep")
	var lines []string
	e.p.leftoverLogins(ctx, func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
	if len(lines) != 0 {
		t.Fatalf("leftovers %v", lines)
	}
	e.untilOn([]string{"me@example.com"})
	e.act("disconnect", nil)
	check("after disconnect")
}

// Fix list row 10: a plugin started again (a new memory) revokes the sessions
// once before its first "on", so an address removed while it was down keeps
// no session; then never again while the list holds.
func TestLoginRestartRevokesOnce(t *testing.T) {
	e := newLoginEnv(t, true)
	list := []string{"me@example.com", "you@example.com"}
	e.untilOn(list)
	n := len(e.fake.Revoked())
	// The plugin restarts; meanwhile the list lost an address.
	loginMemos.mu.Lock()
	delete(loginMemos.m, e.p)
	loginMemos.mu.Unlock()
	e.fake.FailRevoke(true)
	if a := e.convergeLogin([]string{"me@example.com"}, loginHost)[0]; a.Login == sdk.LoginOn {
		t.Fatalf("on without the revoke after a restart: %+v", a)
	}
	e.fake.FailRevoke(false)
	if a := e.untilOn([]string{"me@example.com"}); a.Login != sdk.LoginOn || len(e.fake.Revoked()) != n+1 {
		t.Fatalf("%+v revoked %v", a, e.fake.Revoked())
	}
	e.untilOn([]string{"me@example.com"})
	if len(e.fake.Revoked()) != n+1 {
		t.Fatalf("revoked again while the list holds: %v", e.fake.Revoked())
	}
}

// Fix list row 15: the application exists before the tunnel's route and the
// CNAME are written; disconnect removes the route before Access.
func TestLoginAccessBeforeTheRoute(t *testing.T) {
	e := newLoginEnv(t, true)
	e.fake.GuardHost(loginHost)
	e.convergeLogin([]string{"me@example.com"}, loginHost)
	if len(e.fake.Violations()) != 0 {
		t.Fatal(e.fake.Violations())
	}
	e.untilOn([]string{"me@example.com"})
	e.act("disconnect", nil)
	if len(e.fake.Violations()) != 0 {
		t.Fatal(e.fake.Violations())
	}
}
