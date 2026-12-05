package main

import (
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The account lists zones the token has no DNS right in (HTTP 403 on their
// records): nothing of ours can be there, so a clean disconnect stays clean.
func TestDisconnectSkipsZonesTheTokenCannotRead(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.AddZone("blind.org", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.converge("app.example.com")
	e.fake.Deny(fakecf.PermDNS+":blind.org", true)
	lines, _, err := e.action("disconnect")
	text := strings.Join(lines, "\n")
	if err != nil || strings.Contains(text, "again") || strings.Contains(text, "incomplete") {
		t.Fatalf("a clean run is called incomplete: %v\n%s", err, text)
	}
	if n := strings.Count(text, "zone blind.org: not readable"); n != 1 {
		t.Fatalf("the zone is named %d times, want once:\n%s", n, text)
	}
}

func entryEnv(t *testing.T) (*env, sdk.EdgeRule) {
	e := offEnv(t, "example.com")
	return e, sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/hooks", Allow: []string{"10.0.0.0/8"}}
}

// The entry point the plugin made is deleted with its last rule.
func TestEmptyEntryPointOfOursIsDeletedWithTheLastRule(t *testing.T) {
	e, rule := entryEnv(t)
	e.convergeRules([]sdk.EdgeRule{rule}, "api.example.com")
	if rs, ok := e.fake.Rules("example.com"); !ok || len(rs) != 1 {
		t.Fatalf("no rule made: %v %v", rs, ok)
	}
	e.convergeRules(nil, "api.example.com")
	if rs, ok := e.fake.Rules("example.com"); ok {
		t.Fatalf("the empty entry point stays: %v", rs)
	}
}

// Disconnect removes it too, also one an earlier version left empty.
func TestDisconnectRemovesAnEmptyEntryPointOfOurs(t *testing.T) {
	e, rule := entryEnv(t)
	e.convergeRules([]sdk.EdgeRule{rule}, "api.example.com")
	rs, _ := e.fake.Rules("example.com")
	e.fake.DeleteRule("example.com", rs[0].ID) // by hand: the entry point stays empty
	if _, ok := e.fake.Rules("example.com"); !ok {
		t.Fatal("the fake dropped the entry point itself")
	}
	if _, _, err := e.action("disconnect"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fake.Rules("example.com"); ok {
		t.Fatal("the empty entry point stays after disconnect")
	}
}

// A ruleset with a rule of a person, or one the person made, is never deleted.
func TestEntryPointWithAForeignRuleIsKept(t *testing.T) {
	e, rule := entryEnv(t)
	e.convergeRules([]sdk.EdgeRule{rule}, "api.example.com")
	e.fake.AddRule("example.com", fakecf.Rule{Action: "challenge", Expression: `(ip.src eq 192.0.2.1)`, Description: "mine", Enabled: true})
	e.convergeRules(nil, "api.example.com")
	if rs, ok := e.fake.Rules("example.com"); !ok || len(rs) != 1 || rs[0].Description != "mine" {
		t.Fatalf("the person's rule is gone or changed: %v %v", rs, ok)
	}
	if _, _, err := e.action("disconnect"); err != nil {
		t.Fatal(err)
	}
	if rs, ok := e.fake.Rules("example.com"); !ok || len(rs) != 1 {
		t.Fatalf("disconnect touched the person's rule: %v %v", rs, ok)
	}
}

// An entry point the person made (not our name), left empty, is not ours.
func TestPersonsEmptyEntryPointIsKept(t *testing.T) {
	e, rule := entryEnv(t)
	person := e.fake.AddRule("example.com", fakecf.Rule{Action: "challenge", Expression: `(ip.src eq 192.0.2.1)`, Description: "mine", Enabled: true})
	e.convergeRules([]sdk.EdgeRule{rule}, "api.example.com")
	e.convergeRules(nil, "api.example.com")
	e.fake.DeleteRule("example.com", person.ID)
	if _, _, err := e.action("disconnect"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fake.Rules("example.com"); !ok {
		t.Fatal("a ruleset the plugin did not create was deleted")
	}
}
