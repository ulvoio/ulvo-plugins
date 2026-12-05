package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
	"github.com/ulvoio/ulvo-plugins/sdk/sdktest"
)

// TestConformance runs the SDK's conformance groups (protocol section 12:
// hello, general hooks, dns, certificates, actions, closed connections,
// secrets) against the plugin with the tunnel off. The proxy suite is for
// proxy plugins and is not run here.
func TestConformance(t *testing.T) {
	var cleanups []func()
	t.Cleanup(func() {
		for _, f := range cleanups {
			f()
		}
	})
	tg := sdktest.Target{
		Manifest: sdktest.Manifest{
			Name: pluginName, Version: pluginVersion, Protocols: []string{sdk.ProtocolVersion},
			ExtensionPoints: []string{sdk.ExtEdge, sdk.ExtDNS, sdk.ExtCertificates, sdk.ExtLogin, sdk.ExtEdgeRules, sdk.ExtCache, sdk.ExtStorage},
			Capabilities:    []string{sdk.CapEdge, sdk.CapDNS, sdk.CapCertificates},
			Config:          []sdktest.ConfigField{{Name: "api_token", Type: "secret"}, {Name: "secrets", Type: "secret"}},
			Actions:         []string{"connect", "status", "disconnect", "console"},
		},
		Config: map[string]any{
			"api_token": apiToken,
			"settings":  map[string]any{"tunnel": "off"}, "secrets": map[string]any{"api_token": apiToken},
			"server_id": testServerID, "connection": "default", "connection_id": "default", "edge_target": edgeTarget,
		},
		New: func() sdktest.Instance {
			fake := fakecf.New(apiToken)
			fake.AddZone("example.com", "acct1")
			p := newPlugin(options{
				apiBase: fake.URL(), allowPrivate: true, secretsDir: t.TempDir(), metricsAddr: "127.0.0.1:0",
				dnsSleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
				lookupTXT: func(_ context.Context, name string) ([]string, error) {
					var out []string
					for _, r := range fake.Records("example.com") {
						if r.Type == "TXT" && r.Name == name {
							out = append(out, r.Content)
						}
					}
					return out, nil
				},
			})
			cleanups = append(cleanups, fake.Close, p.shutdown)
			return sdktest.Instance{
				Plugin: p.sdkPlugin(),
				DNS: &sdktest.DNSFixture{
					Zone: "example.com.",
					Records: func() []sdktest.ProviderRecord {
						var out []sdktest.ProviderRecord
						for _, r := range fake.Records("example.com") {
							out = append(out, sdktest.ProviderRecord{Name: r.Name, Type: r.Type, Value: r.Content,
								Managed: strings.HasPrefix(r.Comment, "ulvo:")})
						}
						return out
					},
					Seed: func(r sdktest.ProviderRecord) {
						fake.AddRecord("example.com", fakecf.Record{Type: r.Type, Name: strings.TrimSuffix(r.Name, "."), Content: r.Value})
					},
				},
				Certificates: &sdktest.CertificatesFixture{Host: "app.example.com"},
				Hang:         func() func() { fake.Hang(true); return func() { fake.Hang(false) } },
				Fail:         func(error) func() { fake.EchoToken(true); return func() { fake.EchoToken(false) } },
			}
		},
	}
	for _, f := range sdktest.CheckConformance(t, tg) {
		t.Errorf("%s: %s", f.Check, f.Message)
	}
}
