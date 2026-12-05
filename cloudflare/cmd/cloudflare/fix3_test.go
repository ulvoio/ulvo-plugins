package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

func purgeStatusText(e *env) string {
	lines, _, _ := e.action("status")
	return strings.Join(lines, "\n")
}

// Cloudflare answers a purge without the permission with 401, code 10000.
func TestPurgeAnswer401Code10000IsAMissingPermission(t *testing.T) {
	e := purgeEnv(t)
	e.fake.Deny(fakecf.PermCachePurge, true)
	e.fake.DenyPurgeAs401(10000)
	res, _ := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if a := answers(res)["www.example.com"]; a.Error != "the token lacks Zone, Cache Purge, Purge" {
		t.Fatalf("%+v", a)
	}
	if s := purgeStatusText(e); !strings.Contains(s, "permission missing: Zone, Cache Purge, Purge") {
		t.Fatalf("status: %s", s)
	}
}

// A 401 of another code counts as a missing permission only after the token
// was verified in this process; before that it may be a bad token.
func TestPurge401CountsAsPermissionOnlyForAVerifiedToken(t *testing.T) {
	e := purgeEnv(t)
	e.fake.Deny(fakecf.PermCachePurge, true)
	e.fake.DenyPurgeAs401(9999)
	res, _ := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if a := answers(res)["www.example.com"]; strings.Contains(a.Error, "lacks") {
		t.Fatalf("an unverified token's 401 became a missing permission: %+v", a)
	}
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	res, _ = e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if a := answers(res)["www.example.com"]; a.Error != "the token lacks Zone, Cache Purge, Purge" {
		t.Fatalf("%+v", a)
	}
	if s := purgeStatusText(e); !strings.Contains(s, "permission missing: Zone, Cache Purge, Purge") {
		t.Fatalf("status: %s", s)
	}
}

func TestForbiddenKeepsAnInvalidTokenApart(t *testing.T) {
	verify := &apiError{Op: "token verify", Status: 401, Code: 10000}
	if forbidden(verify) {
		t.Fatal("the token check's own 401 is an invalid token")
	}
	if !forbidden(&apiError{Status: 403}) {
		t.Fatal("a 403 is not seen")
	}
	if forbidden(&apiError{Op: "purge cache", Status: 401, Code: 1000}) {
		t.Fatal("a 401 of an unverified token is not a missing permission")
	}
}

// What stays after a disconnect says why, and nothing asks for a second run.
func TestDisconnectLoginsLineSaysWhyAndDoesNotAskForARerun(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.converge("app.example.com")
	e.fake.FailConfigWrite(true)
	lines, _, err := e.action("disconnect")
	text := strings.Join(lines, "\n")
	if err == nil {
		t.Fatalf("something stays: %s", text)
	}
	if strings.Contains(text+err.Error(), "disconnect again") {
		t.Fatalf("a second run is asked for: %s", text)
	}
	found := false
	for _, l := range lines {
		if strings.HasPrefix(l, "stays: the logins' Access objects") {
			found = true
			if !strings.Contains(l, "the tunnel's routes") || !strings.Contains(l, "HTTP 500") {
				t.Fatalf("the line has no cause: %s", l)
			}
		}
	}
	if !found {
		t.Fatalf("no line for the logins: %s", text)
	}
	if strings.Count(err.Error(), "at Cloudflare stays") > 1 {
		t.Fatalf("the error repeats itself: %v", err)
	}
}

func TestDisconnectCleanRunAsksForNothing(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.converge("app.example.com")
	lines, _, err := e.action("disconnect")
	if err != nil || strings.Contains(strings.Join(lines, "\n"), "again") {
		t.Fatalf("%v %v", err, lines)
	}
}

func TestEdgeAllowCountsAreClearedWhenNoRuleIsAsked(t *testing.T) {
	e := edgeAllowEnv(t)
	bad := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"gone.example.com"}, Path: "/y", Allow: []string{"10.0.0.0/8"}}
	e.convergeRules([]sdk.EdgeRule{bad}, "api.example.com")
	if s := purgeStatusText(e); !strings.Contains(s, "edge allow rules: 1 asked, 1 refused") {
		t.Fatalf("the counts are not there to be cleared: %s", s)
	}
	e.convergeRules(nil, "api.example.com")
	if s := purgeStatusText(e); strings.Contains(s, "edge allow rules") {
		t.Fatalf("stale counts: %s", s)
	}
}
