package sdk_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

func edgeCore(t *testing.T, cfg map[string]any) *sdktest.Core {
	t.Helper()
	return sdktest.NewCore(t, sdktest.Options{
		Manifest: sdktest.Manifest{
			Name: "t-edge", Version: "0.1.0", Protocols: []string{sdk.ProtocolVersion},
			ExtensionPoints: []string{sdk.ExtEdge}, Capabilities: []string{sdk.CapEdge},
			Config:  []sdktest.ConfigField{{Name: "secrets", Type: "secret"}},
			Actions: []string{"connect"},
		},
		Config: cfg,
	})
}

func TestEdgeConvergeAnswersFromTheFake(t *testing.T) {
	core := edgeCore(t, nil)
	fake := sdktest.NewFakeEdge(map[string]sdk.EdgeAnswer{
		"b.example.com": {Kind: sdk.EdgeKindOutside, Detail: strings.Repeat("é", 400)},
	})
	core.StartReady(fake.Plugin("t-edge", "0.1.0"))
	if h := core.Hellos(); !slices.Equal(h[0].ExtensionPoints, []string{sdk.ExtEdge}) || !slices.Equal(h[0].Protocols, []string{"0.4"}) {
		t.Fatalf("hello: %+v", h[0])
	}
	res, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{ServerID: "s1", Hosts: []sdk.EdgeHost{
		{Host: "a.example.com", Project: "p", Environment: "prod"}, {Host: "b.example.com", Project: "p", Environment: "prod"}}})
	if err != nil || len(res.Hosts) != 2 || res.Hosts[0].Kind != sdk.EdgeKindEdge || res.Hosts[1].Kind != sdk.EdgeKindOutside {
		t.Fatalf("converge: %+v %v", res, err)
	}
	if d := res.Hosts[1].Detail; len(d) > sdk.MaxText || len(d) < sdk.MaxText-3 || !strings.HasPrefix(d, "é") {
		t.Fatalf("detail must be clipped to MaxText on a rune boundary, has %d bytes", len(d))
	}
	if rq := fake.Requests(); len(rq) != 1 || rq[0].ServerID != "s1" {
		t.Fatalf("requests: %+v", rq)
	}
	// Empty is [] and not null.
	raw, err := core.Raw(t.Context(), "POST", sdk.HookEdgeConverge, nil, []byte(`{"server_id":"s1","hosts":[]}`))
	if err != nil || raw.Status != 200 || !strings.Contains(string(raw.Body), `"hosts":[]`) {
		t.Fatalf("empty converge: %v %v", raw, err)
	}
}

func TestEdgeKindsProxiedAndDirectAndAddress(t *testing.T) {
	core := edgeCore(t, nil)
	fake := sdktest.NewFakeEdge(map[string]sdk.EdgeAnswer{
		"a.example.com": {Kind: sdk.EdgeKindProxied, Error: "the zone's SSL/TLS mode is Flexible"},
		"b.example.com": {Kind: sdk.EdgeKindDirect, Detail: "record not made by Podos"},
	})
	core.StartReady(fake.Plugin("t-edge", "0.1.0"))
	res, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{ServerID: "s1", Address: "192.0.2.10", Hosts: []sdk.EdgeHost{
		{Host: "a.example.com"}, {Host: "b.example.com"}, {Host: "*.example.com"}}})
	if err != nil || len(res.Hosts) != 3 || res.Hosts[0].Kind != "proxied" || res.Hosts[0].Error == "" || res.Hosts[1].Kind != "direct" {
		t.Fatalf("converge: %+v %v", res, err)
	}
	if rq := fake.Requests(); len(rq) != 1 || rq[0].Address != "192.0.2.10" || rq[0].Hosts[2].Host != "*.example.com" {
		t.Fatalf("requests: %+v", rq)
	}
}

func TestEdgeConvergeRefusals(t *testing.T) {
	core := edgeCore(t, nil)
	core.StartReady(sdktest.NewFakeEdge(nil).Plugin("t-edge", "0.1.0"))
	hosts := make([]sdk.EdgeHost, sdk.MaxEdgeHosts+1)
	for i := range hosts {
		hosts[i] = sdk.EdgeHost{Host: fmt.Sprintf("h%d.example.com", i)}
	}
	if _, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{Hosts: hosts}); err == nil {
		t.Fatal("more than MaxEdgeHosts must be refused")
	}
	if _, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{Hosts: []sdk.EdgeHost{{Host: ""}}}); err == nil {
		t.Fatal("an empty host must be refused")
	}
	if _, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{Hosts: hosts[:2000]}); err != nil {
		t.Fatalf("MaxEdgeHosts hosts are fine: %v", err)
	}
}

func TestPluginWithoutEdgeAnswersNotFound(t *testing.T) {
	core := newCore(t, nil)
	core.StartReady(basePlugin())
	_, err := core.EdgeConverge(t.Context(), sdk.EdgeRequest{})
	wantCode(t, "no edge provider", err, sdk.CodeNotFound)
}

func TestEdgeIsAValidatedExtensionPoint(t *testing.T) {
	fake := sdktest.NewFakeEdge(nil)
	err := sdk.RunWith(t.Context(), sdk.Plugin{Name: "t-edge", Version: "0.1.0", ExtensionPoints: []string{sdk.ExtEdge}}, sdk.Options{Dir: emptyDir(t)})
	if err == nil || !strings.Contains(err.Error(), "Edge is not set") {
		t.Fatalf("listing edge without a provider: %v", err)
	}
	err = sdk.RunWith(t.Context(), sdk.Plugin{Name: "t-edge", Version: "0.1.0", Edge: fake, ExtensionPoints: []string{}}, sdk.Options{Dir: emptyDir(t)})
	if err == nil || !strings.Contains(err.Error(), `"edge" is not listed`) {
		t.Fatalf("an edge provider that is not listed: %v", err)
	}
}

func TestActionLastLineCarriesSet(t *testing.T) {
	core := edgeCore(t, nil)
	p := sdktest.NewFakeEdge(nil).Plugin("t-edge", "0.1.0")
	p.Actions["big"] = func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
		return sdk.SetResult(out, map[string]string{"k": strings.Repeat("x", sdk.MaxSetValue+1)})
	}
	p.Actions["failing"] = func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
		_ = sdk.SetResult(out, map[string]string{"never": "sent"})
		return sdk.Errorf(sdk.CodeUnavailable, "cloud said no %s", strings.Repeat("y", 400))
	}
	p.Actions["foreign"] = func(_ context.Context, _ sdk.Args, _ sdk.LineWriter) error {
		return sdk.SetResult(nil, map[string]string{"k": "v"})
	}
	core.StartReady(p)
	lines, set, err := core.ActionResult(t.Context(), "connect", map[string]string{"a": "b"})
	if err != nil || !slices.Equal(lines, []string{"connected"}) || len(set) != 1 || set["tunnel_id"] != "fake" {
		t.Fatalf("connect: %v %v %v", lines, set, err)
	}
	if _, _, err = core.ActionResult(t.Context(), "big", nil); err == nil {
		t.Fatal("a set value over MaxText must be refused")
	}
	_, set, err = core.ActionResult(t.Context(), "failing", nil)
	var e *sdk.Error
	if !errors.As(err, &e) || e.Code != sdk.CodeUnavailable || len(e.Message) > sdk.MaxText || set != nil {
		t.Fatalf("an error line carries no set, a code and at most MaxText bytes: %v %v", err, set)
	}
	if _, _, err = core.ActionResult(t.Context(), "foreign", nil); err == nil {
		t.Fatal("SetResult with a writer that is not the SDK's must fail")
	}
}

func TestProviderConfigKeepsSecretsBehindConfig(t *testing.T) {
	const tok = "tok-very-secret-123"
	core := edgeCore(t, map[string]any{
		"settings":    map[string]any{"tunnel": "on", "account_id": "acc1"},
		"secrets":     map[string]any{"api_token": tok},
		"server_id":   "0123456789abcdef0123456789abcdef",
		"connection":  "project/shop",
		"edge_target": "10.91.0.1:7892",
	})
	var got sdk.Config
	p := sdktest.NewFakeEdge(nil).Plugin("t-edge", "0.1.0")
	p.ConfigChanged = func(_ context.Context, cfg sdk.Config, _ int) error { got = cfg; return nil }
	p.Actions["leak"] = func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
		_ = out.Line("token is " + got.Secret("api_token"))
		return errors.New("failed with " + got.Secret("api_token"))
	}
	core.StartReady(p)
	if got.Secret("api_token") != tok || got.Settings()["tunnel"] != "on" || got.Settings()["account_id"] != "acc1" ||
		got.ServerID() != "0123456789abcdef0123456789abcdef" || got.Connection() != "project/shop" || got.EdgeTarget() != "10.91.0.1:7892" {
		t.Fatalf("accessors: %v", got)
	}
	for _, s := range []string{got.String(), fmt.Sprintf("%v %+v %#v", got, got, got)} {
		if strings.Contains(s, tok) {
			t.Fatalf("a printed Config shows the token: %s", s)
		}
	}
	if got.Secret("nope") != "" || (sdk.Config{}).Secret("x") != "" || (sdk.Config{}).Settings() != nil {
		t.Fatal("absent values are empty")
	}
	lines, _, err := core.ActionResult(t.Context(), "leak", nil)
	if strings.Contains(strings.Join(lines, "|"), tok) || err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("a value of secrets reached an action's output or error: %v %v", lines, err)
	}
}

func TestSecondHelloWithoutSecretsIsAFirstClassConfig(t *testing.T) {
	cfg := sdk.NewConfig(map[string]any{"settings": map[string]any{"a": "b"}, "server_id": "s"}, "secrets")
	if cfg.Secret("api_token") != "" || cfg.Settings()["a"] != "b" || cfg.ServerID() != "s" {
		t.Fatalf("%v", cfg)
	}
}
