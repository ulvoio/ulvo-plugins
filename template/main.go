// Command template is a minimal Podos plugin. It implements the "dns"
// extension point against an in-memory fake provider, so it runs anywhere.
//
// To start your own plugin: copy this directory, replace provider.go's fake
// with calls to your real provider's API, rename the plugin in main.go,
// podos-plugin.toml and main_test.go, and keep main_test.go green.
package main

import (
	"context"

	"github.com/podos-org/podos-plugins/sdk"
)

const (
	pluginName    = "example-dns" // must equal name in podos-plugin.toml
	pluginVersion = "0.1.0"       // must equal version in podos-plugin.toml
)

func main() {
	// Main runs the plugin until SIGTERM and exits non-zero on any failure.
	sdk.Main(newPlugin(newProvider("example.com.")))
}

// newPlugin wires the provider into the SDK. Tests call it with a fresh
// provider.
func newPlugin(prov *provider) sdk.Plugin {
	d := &dnsPlugin{prov: prov}
	return sdk.Plugin{
		Name:    pluginName,
		Version: pluginVersion,
		DNS:     d,

		// Called once with the configuration from hello, then whenever the
		// administrator changes it.
		ConfigChanged: d.configure,

		// Called every tick_seconds. Publish what you need to refresh here.
		Tick: func(ctx context.Context) error {
			return sdk.ClientFrom(ctx).SetStatus(ctx, sdk.StateOK, "using the in-memory fake provider")
		},

		// Actions of podos-plugin.toml: `podos example-dns check`.
		Actions: map[string]sdk.Action{"check": d.check},
	}
}

// dnsPlugin implements sdk.DNSProvider on top of the provider.
type dnsPlugin struct {
	prov *provider
}

// configure reads the configuration. A secret such as api_token arrives here
// and nowhere else: never log it and never put it in an error message.
func (d *dnsPlugin) configure(_ context.Context, cfg sdk.Config, _ int) error {
	token := cfg.Text("api_token")
	if token == "" {
		return sdk.Errorf(sdk.CodeInvalid, "api_token is required")
	}
	d.prov.setToken(token)
	return nil
}

// Present adds the ACME validation value next to any other value of the name.
func (d *dnsPlugin) Present(ctx context.Context, c sdk.DNSChallenge) error {
	return d.prov.addTXT(ctx, c.FQDN, c.Value)
}

// Cleanup removes exactly this value; a value that is gone is success.
func (d *dnsPlugin) Cleanup(ctx context.Context, c sdk.DNSChallenge) error {
	return d.prov.removeTXT(ctx, c.FQDN, c.Value)
}

// Converge makes the provider hold the records Podos wants.
func (d *dnsPlugin) Converge(ctx context.Context, r sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
	res, err := d.prov.converge(ctx, r.Records)
	return sdk.ConvergeResponse{Records: res}, err
}

// check is an example action: each Line is streamed to the user.
func (d *dnsPlugin) check(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
	if err := out.Line("checking the fake provider"); err != nil {
		return err
	}
	if err := d.prov.ping(ctx); err != nil {
		return err
	}
	return out.Line("the provider answers")
}
