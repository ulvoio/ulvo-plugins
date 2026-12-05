package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

func purgeEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, envOpts{tunnel: "off"})
	e.fake.AddZone("example.com", "acct1")
	e.fake.AddZone("example.org", "acct1")
	return e
}

func answers(res sdk.PurgeResponse) map[string]sdk.PurgeAnswer {
	m := map[string]sdk.PurgeAnswer{}
	for _, a := range res.Hosts {
		m[a.Host] = a
	}
	return m
}

func TestPurgeIsOneCallPerZoneByHostAndSkipsWhatIsOutside(t *testing.T) {
	e := purgeEnv(t)
	res, err := e.p.Purge(context.Background(), sdk.PurgeRequest{ServerID: testServerID,
		Hosts: []string{"www.example.com", "api.example.com", "shop.example.org", "other.test", "*.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	got := answers(res)
	for _, h := range []string{"www.example.com", "api.example.com", "shop.example.org"} {
		if got[h].State != sdk.PurgePurged {
			t.Fatalf("%s: %+v", h, got[h])
		}
	}
	for _, h := range []string{"other.test", "*.example.com"} {
		if got[h].State != sdk.PurgeSkipped || got[h].Error == "" {
			t.Fatalf("%s: %+v", h, got[h])
		}
	}
	calls := e.fake.Purged()
	if len(calls) != 2 {
		t.Fatalf("calls: %+v", calls)
	}
	if calls[0].Zone != "example.com" || strings.Join(calls[0].Hosts, ",") != "www.example.com,api.example.com" || calls[1].Zone != "example.org" {
		t.Fatalf("calls: %+v", calls)
	}
}

func TestPurgeRateLimitIsFailedWithTheWords(t *testing.T) {
	e := purgeEnv(t)
	e.fake.LimitPurge(10)
	res, err := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	a := answers(res)["www.example.com"]
	if a.State != sdk.PurgeFailed || !strings.Contains(a.Error, "purge limit of the Cloudflare plan") {
		t.Fatalf("%+v", a)
	}
	lines, _, _ := e.action("status")
	if !strings.Contains(strings.Join(lines, "\n"), "hit the purge limit") {
		t.Fatalf("status: %v", lines)
	}
}

func TestPurgeWithoutThePermissionSaysSo(t *testing.T) {
	e := purgeEnv(t)
	e.fake.Deny(fakecf.PermCachePurge, true)
	res, _ := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	a := answers(res)["www.example.com"]
	if a.State != sdk.PurgeFailed || a.Error != "the token lacks Zone, Cache Purge, Purge" {
		t.Fatalf("%+v", a)
	}
	lines, _, _ := e.action("status")
	if !strings.Contains(strings.Join(lines, "\n"), "permission missing: Zone, Cache Purge, Purge") {
		t.Fatalf("status: %v", lines)
	}
	if len(e.fake.Purged()) != 0 {
		t.Fatal("a refused call was recorded")
	}
}

func TestPurgeRefusesMoreThanTheLimit(t *testing.T) {
	e := purgeEnv(t)
	hosts := make([]string, sdk.MaxPurgeHosts+1)
	for i := range hosts {
		hosts[i] = "a.example.com"
	}
	if _, err := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: hosts}); err == nil {
		t.Fatal("over the limit was accepted")
	}
}

func TestFakePurgeRefusesEverythingButHosts(t *testing.T) {
	e := purgeEnv(t)
	z := e.fake.AddZone("third.net", "acct1")
	for _, body := range []string{`{"purge_everything":true}`, `{"prefixes":["a.third.net/x"]}`, `{"hosts":["a.third.net"],"tags":["t"]}`, `{"hosts":[]}`, `{"hosts":["a.example.com"]}`} {
		if e.fake.PurgeRaw(z.ID, body) == 200 {
			t.Fatalf("accepted %s", body)
		}
	}
	if e.fake.PurgeRaw(z.ID, `{"hosts":["a.third.net"]}`) != 200 {
		t.Fatal("refused a good body")
	}
}
