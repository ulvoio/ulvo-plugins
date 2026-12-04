package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

func TestBuiltinRangesParseAndCount22(t *testing.T) {
	if len(builtinRanges) != 22 {
		t.Fatalf("%d", len(builtinRanges))
	}
	if _, err := checkRanges(builtinRanges); err != nil {
		t.Fatal(err)
	}
	for _, s := range builtinRanges {
		if p := netip.MustParsePrefix(s); p.Masked() != p {
			t.Fatalf("%s is not masked", s)
		}
	}
}

func TestCheckRangesRefusesBadLists(t *testing.T) {
	many := make([]string, sdk.MaxSources+1)
	for i := range many {
		many[i] = "198.51.100.0/24"
	}
	for name, in := range map[string][]string{"none": nil, "bad": {"198.51.100.0/24", "nope"}, "many": many} {
		if _, err := checkRanges(in); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	got, err := checkRanges([]string{"198.51.100.7/24"})
	if err != nil || got[0] != "198.51.100.0/24" {
		t.Fatalf("%v %v", got, err)
	}
}

func (e *env) sources(tunnelOff bool) []string {
	e.t.Helper()
	res, err := e.core.EdgeConverge(context.Background(), sdk.EdgeRequest{ServerID: testServerID, Address: serverAddr,
		Hosts: []sdk.EdgeHost{{Host: "app.example.com", Project: "shop", Environment: "prod"}}})
	if err != nil {
		e.t.Fatal(err)
	}
	return res.Sources
}

func TestConvergeCarriesSourcesWhenTunnelOff(t *testing.T) {
	e := offEnv(t)
	// Before any read: the built-in list.
	if got := e.sources(true); len(got) != 22 {
		t.Fatalf("built-in: %v", got)
	}
	e.fake.SetIPs([]string{"198.51.100.0/24"}, []string{"2001:db8::/32"})
	e.p.startIPs()
	for i := 0; i < 200 && len(e.p.ips.sources()) == 22; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := e.sources(true); strings.Join(got, " ") != "198.51.100.0/24 2001:db8::/32" {
		t.Fatalf("read: %v", got)
	}
	if e.fake.IPsSawAuth() {
		t.Fatal("the token went to /ips")
	}
	// A failed read keeps the last good list.
	e.fake.SetIPsFail(true)
	e.p.refreshIPs(context.Background())
	if got := e.sources(true); len(got) != 2 {
		t.Fatalf("kept: %v", got)
	}
}

func TestConvergeHasNoSourcesWithTunnelOn(t *testing.T) {
	e := newEnv(t, envOpts{})
	res, err := e.core.EdgeConverge(context.Background(), sdk.EdgeRequest{ServerID: testServerID})
	if err != nil || len(res.Sources) != 0 {
		t.Fatalf("%v %v", res.Sources, err)
	}
}

func TestStatusLineOfCloudflaresAddresses(t *testing.T) {
	e := offEnv(t)
	line := func() string {
		lines, _, err := e.action("status")
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			if strings.HasPrefix(l, "Cloudflare's addresses:") {
				return l
			}
		}
		t.Fatalf("no line: %v", lines)
		return ""
	}
	e.fake.SetIPs([]string{"198.51.100.0/24"}, []string{"2001:db8::/32"})
	good := line()
	if !strings.HasPrefix(good, "Cloudflare's addresses: 2 ranges, read ") || !strings.HasSuffix(good, " UTC") {
		t.Fatal(good)
	}
	t.Log(good)
	// Never read, and now failing: the built-in list.
	e2 := offEnv(t)
	e2.fake.SetIPsFail(true)
	lines, _, _ := e2.action("status")
	var bad string
	for _, l := range lines {
		if strings.HasPrefix(l, "Cloudflare's addresses:") {
			bad = l
		}
	}
	if !strings.HasPrefix(bad, "Cloudflare's addresses: the built-in list of 2026-12-04 (Cloudflare's list could not be read: ") {
		t.Fatal(bad)
	}
	t.Log(bad)
	// After a good read, a failure keeps the list and says why.
	e.fake.SetIPsFail(true)
	kept := line()
	if !strings.Contains(kept, "2 ranges, read ") || !strings.Contains(kept, " UTC (the last read failed") {
		t.Fatal(kept)
	}
	t.Log(kept)
}

func TestIPsRefusesARedirect(t *testing.T) {
	e := offEnv(t)
	e.fake.Redirect = "http://127.0.0.1:1/ips"
	if line := e.p.ipsStatusLine(context.Background()); !strings.Contains(line, "built-in") {
		t.Fatal(line)
	}
}

func TestStatusSaysSSLPermissionWorksAfterASignature(t *testing.T) {
	e := offEnv(t)
	csr, _ := csrFor(t, "app.example.com")
	if _, err := e.core.Sign(context.Background(), sdk.SignRequest{Host: "app.example.com", CSRPEM: csr}); err != nil {
		t.Fatal(err)
	}
	lines, _, _ := e.action("status")
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "SSL and Certificates, Edit: works") || strings.Contains(all, "cannot be checked") {
		t.Fatal(all)
	}
}
