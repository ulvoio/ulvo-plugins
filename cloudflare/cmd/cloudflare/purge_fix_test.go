package main

import (
	"context"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// A 429 is not waited out and retried while the hook holds p.mu: one request
// that the fake limits once is answered "limited", the next purge works.
func TestPurgeDoesNotRetryA429(t *testing.T) {
	e := purgeEnv(t)
	e.fake.LimitPurge(1)
	res, err := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	a := answers(res)["www.example.com"]
	if a.State != sdk.PurgeFailed || !strings.Contains(a.Error, "purge limit of the Cloudflare plan") {
		t.Fatalf("a retry hid the limit: %+v", a)
	}
	if len(e.sleeps) != 0 {
		t.Fatalf("the hook waited: %v", e.sleeps)
	}
	res, _ = e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"www.example.com"}})
	if a := answers(res)["www.example.com"]; a.State != sdk.PurgePurged {
		t.Fatalf("the next purge: %+v", a)
	}
}

func TestPurgeChecksEachHostWithValidHost(t *testing.T) {
	e := purgeEnv(t)
	res, _ := e.p.Purge(context.Background(), sdk.PurgeRequest{Hosts: []string{"bad host.example.com", "-x.example.com", "www.example.com"}})
	got := answers(res)
	for _, h := range []string{"bad host.example.com", "-x.example.com"} {
		if got[h].State != sdk.PurgeSkipped {
			t.Fatalf("%s: %+v", h, got[h])
		}
	}
	for _, c := range e.fake.Purged() {
		for _, h := range c.Hosts {
			if strings.ContainsAny(h, " ") || strings.HasPrefix(h, "-") {
				t.Fatalf("sent %q", h)
			}
		}
	}
	if got["www.example.com"].State != sdk.PurgePurged {
		t.Fatalf("%+v", got["www.example.com"])
	}
}
