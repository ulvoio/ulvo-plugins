package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/cloudflare/fakecf"
	"github.com/podos-org/podos-plugins/sdk"
)

func newTestClient(base string, allowPrivate bool) (*apiClient, *[]time.Duration) {
	c := newAPIClient(base, apiToken, allowPrivate)
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return c, &waits
}

func TestClientBacksOffOn429(t *testing.T) {
	f := fakecf.New(apiToken)
	defer f.Close()
	f.Throttle(2)
	c, waits := newTestClient(f.URL(), true)
	if err := c.verifyToken(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 2 || f.CallCount() != 3 {
		t.Fatalf("waits %v, calls %d", *waits, f.CallCount())
	}
	f.Throttle(10)
	err := c.verifyToken(context.Background(), "")
	if !isStatus(err, 429) || f.CallCount() != 3+4 {
		t.Fatalf("a 429 that does not stop must end after the retries: %v, calls %d", err, f.CallCount())
	}
}

func TestClientRefusesPrivateAddressAndRedirect(t *testing.T) {
	f := fakecf.New(apiToken)
	defer f.Close()
	c, _ := newTestClient(f.URL(), false) // loopback is private: R11
	err := c.verifyToken(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "private address") || f.CallCount() != 0 {
		t.Fatalf("an answer from a private address must be refused: %v, calls %d", err, f.CallCount())
	}
	f.Redirect = "http://127.0.0.1:1/steal"
	c, _ = newTestClient(f.URL(), true)
	err = c.verifyToken(context.Background(), "")
	if !isStatus(err, 302) || f.CallCount() != 1 {
		t.Fatalf("a redirect must not be followed: %v, calls %d", err, f.CallCount())
	}
	for _, s := range []string{"10.0.0.1", "192.168.1.1", "172.16.0.5", "169.254.169.254", "127.0.0.1", "::1", "fd00::1", "100.64.0.1", "::ffff:10.0.0.1", "0.0.0.0"} {
		if !blockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must be blocked", s)
		}
	}
	for _, s := range []string{"104.16.0.1", "2606:4700::1"} {
		if blockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must not be blocked", s)
		}
	}
}

func TestClientLimitsAndNeverShowsTheToken(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"result":"` + strings.Repeat("x", maxResponseBytes+10) + `"}`))
	}))
	defer big.Close()
	c, _ := newTestClient(big.URL, true)
	if err := c.verifyToken(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("an answer over the limit: %v", err)
	}
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A server that repeats the Authorization header in its message.
		w.WriteHeader(403)
		w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"bad ` + r.Header.Get("Authorization") + "\\u0007\\u001b[31m" + strings.Repeat("é", 400) + `"}]}`))
	}))
	defer echo.Close()
	c, _ = newTestClient(echo.URL, true)
	err := c.verifyToken(context.Background(), "")
	if err == nil || strings.Contains(err.Error(), apiToken) || strings.ContainsAny(err.Error(), "\x07\x1b") {
		t.Fatalf("error shows the token or a control character: %q", err)
	}
	if !strings.Contains(err.Error(), "code 10000") || len(err.Error()) > 330 {
		t.Fatalf("error: %d bytes %q", len(err.Error()), err)
	}
	if got := clean("a\nb\x00c "+strings.Repeat("é", 300), "secret-value"); len(got) > 300 || strings.ContainsAny(got, "\n\x00") {
		t.Fatalf("clean: %d bytes", len(got))
	}
	// A dead address: the Go error is shown without the token as well.
	c, _ = newTestClient("http://127.0.0.1:1", true)
	if err := c.verifyToken(context.Background(), ""); err == nil || strings.Contains(err.Error(), apiToken) {
		t.Fatalf("transport error: %v", err)
	}
}

func TestConvergeNeedsPermissionsAndSaysWhich(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.fake.Deny(fakecf.PermDNS, true)
	got := e.converge("app.example.com")
	if got[0].Kind != sdk.EdgeKindRefused || !strings.Contains(got[0].Error, "Zone, DNS, Edit") {
		t.Fatalf("missing DNS permission: %+v", got[0])
	}
	e.fake.Deny(fakecf.PermDNS, false)
	e.fake.Deny(fakecf.PermTunnel, true)
	e.p.mu.Lock()
	e.p.cache = cacheEntry{}
	e.p.mu.Unlock()
	got = e.converge("app.example.com")
	if got[0].Kind != sdk.EdgeKindRefused || !strings.Contains(got[0].Error, "Cloudflare Tunnel, Edit") {
		t.Fatalf("missing tunnel permission: %+v", got[0])
	}
	lines, _, err := e.action("status")
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "permission missing: Account, Cloudflare Tunnel, Edit") {
		t.Fatalf("status must name the missing permission: %v %v", lines, err)
	}
}

func TestOnlyThreeMarksTogetherAreOurs(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	_, set, err := e.action("connect")
	if err != nil {
		t.Fatal(err)
	}
	target := set["tunnel_id"] + ".cfargotunnel.com"
	// Our target without our comment, our comment as a TXT, a CNAME with
	// our comment but another target: none of them is ours.
	e.fake.AddRecord("example.com", fakecf.Record{Type: "CNAME", Name: "nocomment.example.com", Content: target, Proxied: true})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "CNAME", Name: "othercomment.example.com", Content: target, Proxied: true, Comment: "podos:" + otherServer})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "TXT", Name: "txt.example.com", Content: target, Comment: "podos:" + testServerID})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "CNAME", Name: "copied.example.com", Content: "x.cfargotunnel.com", Proxied: true, Comment: "podos:" + testServerID})
	before := len(e.fake.Records("example.com"))
	// Converge with no host: nothing of ours exists, nothing may be removed.
	e.converge()
	if _, _, err := e.action("disconnect"); err != nil {
		t.Fatal(err)
	}
	if after := len(e.fake.Records("example.com")); after != before {
		t.Fatalf("records went from %d to %d: something that is not ours was deleted", before, after)
	}
	// The host with a record that has our target but not our comment is outside.
}

func TestDisconnectSaysWhatStaysWhenTheAPIFails(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	e.converge("app.example.com")
	e.fake.TunnelOutage(true) // the tunnel API's twelve minutes of 1070
	lines, _, err := e.action("disconnect")
	if err == nil {
		t.Fatalf("a disconnect that leaves something must not end well: %v", lines)
	}
	text := err.Error() + strings.Join(lines, "\n")
	for _, want := range []string{"stays", "tunnel podos-" + testServerID, "1070"} {
		if !strings.Contains(text, want) {
			t.Fatalf("what stays is not said (%q missing): %s", want, text)
		}
	}
	if len(err.Error()) > 400 {
		t.Fatalf("error line too long: %d", len(err.Error()))
	}
	// The records (the public part) were removed first even though the tunnel API is down.
	for _, r := range e.fake.Records("example.com") {
		if r.Name == "app.example.com" {
			t.Fatal("the public record must go first")
		}
	}
	// And it can be run again once the API is back.
	e.fake.TunnelOutage(false)
	if lines, _, err := e.action("disconnect"); err != nil {
		t.Fatalf("second disconnect: %v %v", err, lines)
	}
	if len(e.fake.Tunnels()) != 0 {
		t.Fatal("the tunnel is still there")
	}
}

func TestTunnelOffWithoutAnAddressIsOutsideForEveryHost(t *testing.T) {
	e := newEnv(t, envOpts{tunnel: "off"})
	e.fake.AddZone("example.com", "acct1")
	lines, set, err := e.action("connect")
	if err != nil || set["tunnel_id"] != "" || len(e.fake.Tunnels()) != 0 {
		t.Fatalf("connect with the tunnel off: %v %v %v", lines, set, err)
	}
	got := e.converge("app.example.com", "x.nozone.net")
	// outside, never refused: a refusal would hold a working host
	if kinds(got) != "app.example.com=outside x.nozone.net=outside" ||
		got[0].Detail != "this connection has no address: run podos cloudflare connect again" {
		t.Fatalf("%v", got)
	}
	if len(e.fake.Records("example.com")) != 0 {
		t.Fatal("a record was made without an address")
	}
	if e.p.sup != nil {
		t.Fatal("cloudflared must not run with the tunnel off")
	}
}

func TestSecondHelloWithoutSecretsKeepsTheToken(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	cfg := sdk.NewConfig(map[string]any{
		"settings": map[string]any{"tunnel": "on"}, "server_id": testServerID, "connection": "project/shop", "connection_id": connectionID, "edge_target": edgeTarget,
	}, "secrets")
	if err := e.p.configChanged(context.Background(), cfg, 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.action("connect"); err != nil {
		t.Fatalf("the token must stay in memory for the run: %v", err)
	}
	bad := sdk.NewConfig(map[string]any{"server_id": "short", "edge_target": edgeTarget}, "secrets")
	if err := e.p.configChanged(context.Background(), bad, 3); err == nil {
		t.Fatal("a server id that is not 32 hex digits must be refused")
	}
}

func TestConvergeIsOnlyAskedAboutItsOwnServer(t *testing.T) {
	e := newEnv(t, envOpts{})
	_, err := e.core.EdgeConverge(context.Background(), sdk.EdgeRequest{ServerID: otherServer})
	if err == nil {
		t.Fatal("a request for another server id must be refused")
	}
}

func TestListFailsAfterTwentyPagesWhenThereAreMore(t *testing.T) {
	pages := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":[],"result_info":{"page":1,"total_pages":21}}`))
	}))
	defer srv.Close()
	c, _ := newTestClient(srv.URL, true)
	err := c.list(context.Background(), "test", "/zones", nil, func(json.RawMessage) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "more than 20 pages of records") || pages != 20 {
		t.Fatalf("err %v after %d pages", err, pages)
	}
}
