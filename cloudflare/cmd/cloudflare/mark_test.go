package main

import (
	"context"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// hello feeds the plugin a configuration as the core would: the settings and,
// when token is not empty, the secret.
func (e *env) hello(settings map[string]any, token string) {
	e.t.Helper()
	secrets := map[string]any{}
	if token != "" {
		secrets["api_token"] = token
	}
	cfg := sdk.NewConfig(map[string]any{
		"settings": settings, "secrets": secrets, "server_id": testServerID,
		"connection": "project/shop", "connection_id": connectionID, "edge_target": edgeTarget,
	}, "secrets")
	if err := e.p.configChanged(context.Background(), cfg, 2); err != nil {
		e.t.Fatal(err)
	}
}

// writesTo counts the calls that are not reads on the tunnel with this id.
func (e *env) writesTo(id string) int {
	n := 0
	for _, c := range e.fake.Calls() {
		if c.Method != "GET" && strings.Contains(c.Path, "/cfd_tunnel/"+id) {
			n++
		}
	}
	return n
}

func TestStoredIdOfATunnelWithAnotherNameIsNeverWrittenOrDeleted(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	foreign := e.fake.AddTunnel("acct1", "podos-"+otherServer+"-project-shop")
	// After a restore the stored id may be the live server's tunnel.
	e.hello(map[string]any{"tunnel": "on", "account_id": "acct1", "tunnel_id": foreign.ID}, "")
	e.fake.ResetCalls()
	got := e.converge("app.example.com")
	if len(got) != 1 || got[0].Kind == "" {
		t.Fatalf("converge: %v", got)
	}
	if n := e.writesTo(foreign.ID); n != 0 {
		t.Fatalf("%d writes to a tunnel that is not ours", n)
	}
	if len(e.fake.Ingress(foreign.ID)) != 0 {
		t.Fatal("the foreign tunnel's routes changed")
	}
	if e.p.tunnelID == foreign.ID {
		t.Fatal("the foreign id was not forgotten")
	}
	// The tunnel found by name is ours and carries the route.
	if len(e.fake.Ingress(e.p.tunnelID)) == 0 {
		t.Fatalf("no route in our tunnel %s", e.p.tunnelID)
	}
}

func TestDisconnectWithAForeignStoredIdDeletesNothingAndEndsClean(t *testing.T) {
	e := newEnv(t, envOpts{})
	foreign := e.fake.AddTunnel("acct1", "podos-"+otherServer+"-project-shop")
	e.hello(map[string]any{"tunnel": "on", "account_id": "acct1", "tunnel_id": foreign.ID}, "")
	e.fake.ResetCalls()
	lines, _, err := e.action("disconnect")
	if err != nil {
		t.Fatalf("disconnect must end clean: %v %v", err, lines)
	}
	if n := e.writesTo(foreign.ID); n != 0 {
		t.Fatalf("%d writes to a tunnel that is not ours", n)
	}
	if len(e.fake.Tunnels()) != 1 {
		t.Fatal("a tunnel was deleted")
	}
}

func TestATunnelNameThatContainsOursIsNotOurs(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	longer := e.fake.AddTunnel("acct1", e.p.tunnelName()+"-bar")
	// converge and disconnect, before any connect: only the longer name exists.
	e.hello(map[string]any{"tunnel": "on", "account_id": "acct1"}, "")
	if got := kinds(e.converge("app.example.com")); got != "app.example.com=refused" {
		t.Fatalf("a longer name was taken for ours: %s", got)
	}
	if _, _, err := e.action("disconnect"); err != nil {
		t.Fatal(err)
	}
	if e.writesTo(longer.ID) != 0 || len(e.fake.Tunnels()) != 1 {
		t.Fatal("a tunnel whose name only contains ours was touched")
	}
	// connect makes its own.
	_, set, err := e.action("connect")
	if err != nil || set["tunnel_id"] == longer.ID || len(e.fake.Tunnels()) != 2 {
		t.Fatalf("connect: %v %v", set, err)
	}
}

func TestANewTokenStartsFromNothingAndFindsAccountAndTunnelByName(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct2")
	// What the old token of another account had left in memory.
	e.hello(map[string]any{"tunnel": "on", "account_id": "acct1", "tunnel_id": "tun-of-acct1"}, "")
	e.fake.SetToken("another-token-0123456789abcdef")
	// The core deletes account_id, tunnel_id and zones at a token write.
	e.hello(map[string]any{"tunnel": "on"}, "another-token-0123456789abcdef")
	if e.p.accountID != "" || e.p.tunnelID != "" || e.p.sup != nil {
		t.Fatalf("state survived the new token: %q %q", e.p.accountID, e.p.tunnelID)
	}
	_, set, err := e.action("connect")
	if err != nil || set["account_id"] != "acct2" || set["tunnel_id"] == "" {
		t.Fatalf("connect with a token of another account: %v %v", set, err)
	}
	// The same again from the empty state finds the tunnel by name.
	id := set["tunnel_id"]
	e.hello(map[string]any{"tunnel": "on"}, "third-token-0123456789abcdef-x")
	e.fake.SetToken("third-token-0123456789abcdef-x")
	_, set, err = e.action("connect")
	if err != nil || set["tunnel_id"] != id || len(e.fake.Tunnels()) != 1 {
		t.Fatalf("the tunnel was not found by name: %v %v", set, err)
	}
}

func TestTokenOfTwoAccountsOrNoZoneSaysWhatToDo(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.AddZone("example.org", "acct2")
	_, _, err := e.action("connect")
	if err == nil || !strings.Contains(err.Error(), "use a token that sees the zones of one account") || strings.Contains(err.Error(), "account_id") {
		t.Fatalf("two accounts: %v", err)
	}
	e = newEnv(t, envOpts{})
	_, _, err = e.action("connect")
	if err == nil || !strings.Contains(err.Error(), "the token sees no zone: give it Zone, Zone, Read and Zone, DNS, Edit on the zone") {
		t.Fatalf("no zone: %v", err)
	}
}

func TestOurRuleWithAnOriginRequestIsWrittenBackToOurs(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	_, set, err := e.action("connect")
	if err != nil {
		t.Fatal(err)
	}
	e.converge("app.example.com")
	id := set["tunnel_id"]
	e.fake.SetIngress(id, []map[string]any{
		{"hostname": "app.example.com", "service": "http://" + edgeTarget, "originRequest": map[string]any{"noTLSVerify": true}},
		{"service": "http_status:404"},
	})
	e.p.cache = cacheEntry{}
	e.converge("app.example.com")
	for _, r := range e.fake.Ingress(id) {
		if _, bad := r["originRequest"]; bad {
			t.Fatalf("the rule kept its originRequest: %v", e.fake.Ingress(id))
		}
	}
}
