package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/cloudflare/fakecf"
	"github.com/podos-org/podos-plugins/sdk"
)

func TestZonesThatDoNotFitEndWithTheClipMarker(t *testing.T) {
	var names []string
	for i := 0; i < 400; i++ {
		names = append(names, fmt.Sprintf("zone-number-%04d.example.com", i))
	}
	got := joinClipped(names, sdk.MaxSetValue)
	if len(got) > sdk.MaxSetValue || !strings.HasSuffix(got, ",...") {
		t.Fatalf("%d bytes, ends %q", len(got), got[len(got)-20:])
	}
	for _, z := range strings.Split(got, ",") {
		if z != "..." && !strings.HasPrefix(z, "zone-number-") || strings.Contains(z, "zone-number-") && !strings.HasSuffix(z, ".example.com") {
			t.Fatalf("a name was cut: %q", z)
		}
	}
	if fit := joinClipped(names[:3], sdk.MaxSetValue); strings.Contains(fit, "...") || strings.Count(fit, ",") != 2 {
		t.Fatalf("a list that fits was marked: %q", fit)
	}
	if joinClipped(nil, 10) != "" {
		t.Fatal("empty list")
	}
}

func TestConnectSetsALongZoneListUpTo3500Bytes(t *testing.T) {
	e := newEnv(t, envOpts{tunnel: "off"})
	for i := 0; i < 200; i++ {
		e.fake.AddZone(fmt.Sprintf("zone-number-%04d.example.com", i), "acct1")
	}
	_, set, err := e.action("connect")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(set["zones"]); n <= 300 || n > sdk.MaxSetValue || !strings.HasSuffix(set["zones"], ",...") {
		t.Fatalf("zones: %d bytes", n)
	}
}

func TestADeepNameIsMadeDNSOnlyAndTheFirstLevelWildcardStaysProxied(t *testing.T) {
	const detail = "record made by Podos, DNS only: Cloudflare's free certificate does not cover this name"
	e := offEnv(t)
	got := e.convergeAt(serverAddr, "a.b.example.com", "*.c.example.com", "*.example.com", "x.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindDirect, detail)
	wantAnswer(t, got, 1, sdk.EdgeKindDirect, detail)
	wantAnswer(t, got, 2, sdk.EdgeKindPending, "")
	wantAnswer(t, got, 3, sdk.EdgeKindPending, "")
	for name, proxied := range map[string]bool{"a.b.example.com": false, "*.c.example.com": false, "*.example.com": true, "x.example.com": true} {
		r, ok := e.recordOf("example.com", name, "A")
		if !ok || r.Proxied != proxied {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	// A record that exists is read as it is, whatever the depth: the user may
	// turn the cloud on and it stays on.
	r, _ := e.recordOf("example.com", "a.b.example.com", "A")
	e.fake.Patch(r.ID, func(r *fakecf.Record) { r.Proxied = true })
	got = e.convergeAt(serverAddr, "a.b.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindProxied, "record made by Podos")
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "h.g.example.com", Content: "198.51.100.1", Proxied: true})
	wantAnswer(t, e.convergeAt(serverAddr, "h.g.example.com"), 0, sdk.EdgeKindProxied, "record not made by Podos")
}

func TestStatusSaysTheSSLPermissionCannotBeCheckedYet(t *testing.T) {
	e := offEnv(t)
	lines, _, err := e.action("status")
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "SSL and Certificates, Edit cannot be checked before the first certificate is signed") {
		t.Fatalf("%v %v", err, lines)
	}
}
