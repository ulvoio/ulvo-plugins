package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

const loginHost = "app.example.com"

// newLoginEnv is a connected plugin with the tunnel on, the zone, a Zero
// Trust organization with a one-time PIN provider, and the host guarded: the
// fake records a route without an application of its domain.
func newLoginEnv(t *testing.T, idp bool) *env {
	t.Helper()
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.SetAccessOrg("acme")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	if idp {
		if _, err := e.p.api.createOneTimePIN(context.Background(), e.p.accountID, "One-time PIN"); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) convergeLogin(entries []string, hosts ...string) []sdk.EdgeAnswer {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID}
	for _, h := range hosts {
		eh := sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"}
		if entries != nil {
			eh.Login = &sdk.LoginWant{Name: "shop.prod.web", Entries: entries}
		}
		req.Hosts = append(req.Hosts, eh)
	}
	res, err := e.core.EdgeConverge(context.Background(), req)
	if err != nil {
		e.t.Fatalf("converge: %v", err)
	}
	return res.Hosts
}

// untilOn converges until the host is an edge host (its route is new on the
// first call) and returns the last answer.
func (e *env) untilOn(entries []string) sdk.EdgeAnswer {
	e.t.Helper()
	var a sdk.EdgeAnswer
	for i := 0; i < 3; i++ {
		a = e.convergeLogin(entries, loginHost)[0]
		if a.Kind == sdk.EdgeKindEdge && a.Login == sdk.LoginOn {
			break
		}
	}
	return a
}

func (e *env) loginObjects() (apps, pols []string) {
	for _, a := range e.fake.AccessApps() {
		apps = append(apps, a["name"].(string))
	}
	for _, p := range e.fake.AccessPolicies() {
		pols = append(pols, p["name"].(string))
	}
	return apps, pols
}

// The end to end path against the fake: on, a changed list (sessions revoked
// when an entry leaves), the key removed (objects deleted), naming.
func TestLoginConvergeEndToEnd(t *testing.T) {
	e := newLoginEnv(t, true)
	// The owner's own objects in the same account, and another connection's.
	e.fake.SetAccessOrg("acme")
	own := e.p.loginObjectName("shop.prod.web")
	if !strings.HasPrefix(own, "ulvo-"+testServerID+"-") || !strings.Contains(own, "-login_shop.prod.web") || own == "ulvo-"+testServerID+"-login_shop.prod.web" {
		t.Fatalf("the name carries no connection: %s", own)
	}
	ctx := context.Background()
	foreign := "ulvo-" + testServerID + "-project-other-login_shop.prod.web"
	for _, name := range []string{"Owner's own policy", foreign} {
		if _, err := e.p.api.createAccessPolicy(ctx, e.p.accountID, map[string]any{"name": name, "decision": "allow",
			"include": []map[string]any{{"email": map[string]any{"email": "boss@example.com"}}}}); err != nil {
			t.Fatal(err)
		}
	}

	list := []string{"me@example.com", "@example.org"}
	a := e.untilOn(list)
	if a.Login != sdk.LoginOn || a.LoginHash != sdk.LoginHashOf("shop.prod.web", list) {
		t.Fatalf("answer %+v", a)
	}
	apps := e.fake.AccessApps()
	if len(apps) != 1 || apps[0]["name"] != own || apps[0]["domain"] != loginHost {
		t.Fatalf("applications %v", apps)
	}
	idps := e.fake.AccessIdPs()
	if got := toJSON(apps[0]["allowed_idps"]); len(idps) != 1 || got != `["`+idps[0]["id"].(string)+`"]` {
		t.Fatalf("allowed_idps %s, providers %v", got, idps)
	}
	if !strings.Contains(toJSON(e.fake.AccessPolicies()), `"email_domain":{"domain":"example.org"}`) {
		t.Fatalf("policies %s", toJSON(e.fake.AccessPolicies()))
	}
	// The first "on" of this process revokes once (fix list row 10: the
	// plugin cannot know what a list before its start let in).
	if strings.Join(e.fake.Revoked(), ",") != own {
		t.Fatalf("first on: revoked %v", e.fake.Revoked())
	}
	e.untilOn(list)
	if len(e.fake.Revoked()) != 1 {
		t.Fatalf("the same list again: revoked %v", e.fake.Revoked())
	}

	// An entry added: no revoke; an entry removed: revoked before on.
	more := []string{"me@example.com", "@example.org", "you@example.com"}
	if a := e.untilOn(more); a.LoginHash != sdk.LoginHashOf("shop.prod.web", more) || len(e.fake.Revoked()) != 1 {
		t.Fatalf("added: %+v revoked %v", a, e.fake.Revoked())
	}
	less := []string{"me@example.com"}
	e.fake.FailRevoke(true)
	if a := e.convergeLogin(less, loginHost)[0]; a.Login == sdk.LoginOn || a.LoginHash != "" {
		t.Fatalf("on without the revoke: %+v", a)
	}
	e.fake.FailRevoke(false)
	if a := e.untilOn(less); a.LoginHash != sdk.LoginHashOf("shop.prod.web", less) || strings.Join(e.fake.Revoked(), ",") != own+","+own {
		t.Fatalf("removed: %+v revoked %v", a, e.fake.Revoked())
	}

	// The key removed: the host stays, its application and policy go; the
	// owner's and the other connection's objects stay.
	if a := e.convergeLogin(nil, loginHost)[0]; a.Login != "" || a.Kind != sdk.EdgeKindEdge {
		t.Fatalf("no login asked: %+v", a)
	}
	gotApps, gotPols := e.loginObjects()
	if len(gotApps) != 0 || strings.Join(gotPols, ",") != "Owner's own policy,"+foreign {
		t.Fatalf("after removal: apps %v policies %v", gotApps, gotPols)
	}
	if len(e.fake.Violations()) != 0 {
		t.Fatal(e.fake.Violations())
	}
}

// The plugin answers the hash of what it READ BACK: an edit at Cloudflare that
// the update cannot undo shows as pending, never as the asked list's hash.
func TestLoginAnswersTheListReadBack(t *testing.T) {
	e := newLoginEnv(t, true)
	list := []string{"me@example.com"}
	e.untilOn(list)
	// Someone adds a rule of another kind to our policy: we write it back,
	// and the read back must hold our list again before on.
	e.fake.EditAccessPolicy(e.p.loginObjectName("shop.prod.web"), func(p map[string]any) {
		p["include"] = []any{map[string]any{"everyone": map[string]any{}}}
	})
	a := e.convergeLogin(list, loginHost)[0]
	if a.Login != sdk.LoginOn || a.LoginHash != sdk.LoginHashOf("shop.prod.web", list) {
		t.Fatalf("after repair: %+v", a)
	}
	if !strings.Contains(toJSON(e.fake.AccessPolicies()), `"me@example.com"`) || strings.Contains(toJSON(e.fake.AccessPolicies()), "everyone") {
		t.Fatalf("not repaired: %s", toJSON(e.fake.AccessPolicies()))
	}
	// entriesOf reads only what the policy holds.
	got, ok := entriesOf([]map[string]any{{"email": map[string]any{"email": "B@x.org"}}, {"email_domain": map[string]any{"domain": "a.org"}}})
	if !ok || strings.Join(got, ",") != "@a.org,b@x.org" {
		t.Fatalf("entries %v", got)
	}
	if _, ok := entriesOf([]map[string]any{{"everyone": map[string]any{}}}); ok {
		t.Fatal("everyone is not an entry")
	}
}

// Every refusal: the login is not on, and the host's answer says why.
func TestLoginRefusals(t *testing.T) {
	list := []string{"me@example.com"}
	t.Run("no identity provider: none is made", func(t *testing.T) {
		e := newLoginEnv(t, false)
		a := e.untilOn(list)
		if a.Login != sdk.LoginRefused || !strings.Contains(a.Error, "one-time PIN") || len(e.fake.AccessIdPs()) != 0 || len(e.fake.AccessApps()) != 0 {
			t.Fatalf("%+v idps %v", a, e.fake.AccessIdPs())
		}
	})
	t.Run("zone in another account", func(t *testing.T) {
		e := newLoginEnv(t, true)
		e.fake.AddZone("other.org", "acct2")
		e.p.zoneCache = nil
		var a sdk.EdgeAnswer
		for i := 0; i < 3; i++ {
			a = e.convergeLogin(list, "app.other.org")[0]
		}
		if a.Login == sdk.LoginOn || len(e.fake.AccessApps()) != 0 {
			t.Fatalf("%+v", a)
		}
		g := &loginGroup{name: "shop.prod.web", entries: list, hosts: []string{"app.other.org"}}
		e.p.zoneCache, e.p.zoneAt = nil, e.p.zoneAt.AddDate(-1, 0, 0)
		e.p.settleLogins(context.Background(), &loginRun{groups: map[string]*loginGroup{g.name: g}, memo: &loginMemo{}})
		if g.answer != sdk.LoginRefused || !strings.Contains(g.why, "another Cloudflare account") {
			t.Fatalf("group %+v", g)
		}
	})
	t.Run("no organization", func(t *testing.T) {
		e := newLoginEnv(t, true)
		e.fake.SetAccessOrg("")
		e.fake.Deny("access-org", true)
		a := e.untilOn(list)
		if a.Login != sdk.LoginRefused || !strings.Contains(a.Error, "Organizations") {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("no Access permission", func(t *testing.T) {
		e := newLoginEnv(t, true)
		e.fake.Deny("access-apps", true)
		a := e.untilOn(list)
		if a.Login != sdk.LoginRefused || !strings.Contains(a.Error, permAccessApps) {
			t.Fatalf("%+v", a)
		}
	})
	t.Run("Cloudflare silent: pending, nothing deleted", func(t *testing.T) {
		e := newLoginEnv(t, true)
		e.untilOn(list)
		e.fake.FailAccess(502)
		a := e.convergeLogin(nil, loginHost)[0]
		if a.Login != "" {
			t.Fatalf("%+v", a)
		}
		a = e.convergeLogin(list, loginHost)[0]
		if a.Login != sdk.LoginPending || a.LoginHash != "" {
			t.Fatalf("%+v", a)
		}
		e.fake.FailAccess(0)
		if apps, _ := e.loginObjects(); len(apps) != 1 {
			t.Fatalf("deleted while silent: %v", apps)
		}
	})
	t.Run("an invalid list", func(t *testing.T) {
		e := newLoginEnv(t, true)
		a := e.untilOn([]string{"Me@Example.com"})
		if a.Login != sdk.LoginRefused || len(e.fake.AccessApps()) != 0 {
			t.Fatalf("%+v", a)
		}
	})
}

func TestLoginDisconnectRemovesOnlyOurs(t *testing.T) {
	e := newLoginEnv(t, true)
	e.untilOn([]string{"me@example.com"})
	ctx := context.Background()
	if _, err := e.p.api.createAccessPolicy(ctx, e.p.accountID, map[string]any{"name": "ulvo-" + testServerID + "-project-other-login_x.y.z",
		"decision": "allow", "include": []map[string]any{{"email": map[string]any{"email": "a@example.com"}}}}); err != nil {
		t.Fatal(err)
	}
	r := e.act("disconnect", nil)
	apps, pols := e.loginObjects()
	if len(apps) != 0 || strings.Join(pols, ",") != "ulvo-"+testServerID+"-project-other-login_x.y.z" {
		t.Fatalf("apps %v pols %v\n%s", apps, pols, r.text())
	}
}
