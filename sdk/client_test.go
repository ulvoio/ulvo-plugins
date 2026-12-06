package sdk_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
	"github.com/ulvoio/ulvo-plugins/sdk/sdktest"
)

func TestClientHelloAndConfig(t *testing.T) {
	core := newCore(t, func(o *sdktest.Options) { o.ConfigVersion = 7 })
	c := newClient(t, core)
	ctx := t.Context()
	resp, err := c.Hello(ctx, sdk.HelloRequest{Name: "t-plugin", Version: "0.1.0", Protocols: []string{"0.4", "0.0"}, ExtensionPoints: []string{"dns"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Protocol != "0.4" || resp.ConfigVersion != 7 || resp.Config.Text("api_token") != "secret-value-123" || !slices.Equal(resp.SecretFields, []string{"api_token"}) ||
		resp.Server.TickSeconds != 300 || !slices.Contains(resp.Capabilities, "dns") {
		t.Fatalf("unexpected hello answer: %+v", resp)
	}
	cfg, err := c.Config(ctx)
	if err != nil || cfg.ConfigVersion != 7 || cfg.Config.Text("api_token") == "" || !slices.Equal(cfg.SecretFields, []string{"api_token"}) {
		t.Fatalf("config: %+v, %v", cfg, err)
	}
	core.SetConfig(map[string]any{"strict": true, "n": 3}, 8)
	cfg, _ = c.Config(ctx)
	if cfg.ConfigVersion != 8 || !cfg.Config.Bool("strict") || cfg.Config.Int("n") != 3 {
		t.Fatalf("config after change: %+v", cfg)
	}
}

func TestClientHelloRefusals(t *testing.T) {
	ctx := t.Context()
	good := sdk.HelloRequest{Name: "t-plugin", Version: "0.1.0", Protocols: []string{"0.4"}, ExtensionPoints: []string{"dns"}}
	core := newCore(t, nil)
	c := newClient(t, core)

	bad := good
	bad.Name = "other"
	_, err := c.Hello(ctx, bad)
	wantCode(t, "wrong name", err, sdk.CodeInvalid)
	bad = good
	bad.Version = "9.9.9"
	_, err = c.Hello(ctx, bad)
	wantCode(t, "wrong version", err, sdk.CodeInvalid)
	bad = good
	bad.ExtensionPoints = []string{"dns", "not-in-manifest"}
	_, err = c.Hello(ctx, bad)
	wantCode(t, "extension point outside the manifest", err, sdk.CodeInvalid)

	bad = good
	bad.Protocols = []string{"7.0", "0.9"}
	_, err = c.Hello(ctx, bad)
	wantCode(t, "no common version", err, sdk.CodeUnsupportedVersion)
	var e *sdk.Error
	if !errors.As(err, &e) || !slices.Equal(e.Supported, []string{"0.4"}) {
		t.Fatalf("unsupported_version must list the supported versions: %+v", e)
	}
}

func TestClientHelloPicksHighestCommonVersion(t *testing.T) {
	core := newCore(t, func(o *sdktest.Options) { o.Speaks = []string{"0.1", "0.10", "0.2"} })
	c := newClient(t, core)
	resp, err := c.Hello(t.Context(), sdk.HelloRequest{Name: "t-plugin", Version: "0.1.0", Protocols: []string{"0.2", "0.10", "0.1"}, ExtensionPoints: []string{}})
	if err != nil || resp.Protocol != "0.10" {
		t.Fatalf("want 0.10 (numeric order), got %q, %v", resp.Protocol, err)
	}
}

func TestClientStatus(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	if err := c.SetStatus(ctx, sdk.StateOK, "connected"); err != nil {
		t.Fatal(err)
	}
	if s, _ := core.Status(); s.State != "ok" || s.Message != "connected" {
		t.Fatalf("status: %+v", s)
	}
	long := "line one\nline two " + strings.Repeat("x", 500)
	if err := c.SetStatus(ctx, sdk.StateDegraded, long); err != nil {
		t.Fatalf("a long multi-line message must be shortened by the client: %v", err)
	}
	if s, _ := core.Status(); len([]rune(s.Message)) > sdk.MaxStatusMessage || strings.Contains(s.Message, "\n") {
		t.Fatalf("message not shortened: %q", s.Message)
	}
	wantCode(t, "bad state", c.SetStatus(ctx, "great", "x"), sdk.CodeInvalid)
}

func TestClientDomains(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	d, err := c.Domains(t.Context())
	if err != nil || len(d) != 0 {
		t.Fatalf("empty: %v %v", d, err)
	}
	want := []sdk.Domain{{Name: "app.example.com", Namespace: "shop", Environment: "prod", TLS: "auto"}}
	core.SetDomains(want)
	d, err = c.Domains(t.Context())
	if err != nil || !slices.Equal(d, want) {
		t.Fatalf("got %v, %v", d, err)
	}
}

func TestClientIngressPolicy(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	cert, err := c.NewClientCertificate(ctx, sdk.ClientCertificateRequest{CommonName: "origin-pull", ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	ok := sdk.IngressPolicy{
		AllowedSources: []string{"173.245.48.0/20", "2400:cb00::/32"}, VisitorAddressHeader: "CF-Connecting-IP",
		ClientCAPEM: cert.CAPEM, ValidSeconds: 86400,
	}
	if err := c.PutIngressPolicy(ctx, ok); err != nil {
		t.Fatal(err)
	}
	got, has := core.IngressPolicy()
	if !has || !slices.Equal(got.AllowedSources, ok.AllowedSources) || got.VisitorAddressHeader != "CF-Connecting-IP" || got.ValidSeconds != 86400 {
		t.Fatalf("stored policy: %+v", got)
	}

	cases := map[string]sdk.IngressPolicy{
		"empty list":              {AllowedSources: []string{}, ValidSeconds: 3600},
		"bad CIDR":                {AllowedSources: []string{"not-a-cidr"}, ValidSeconds: 3600},
		"header without sources":  {VisitorAddressHeader: "X-Real-IP", ValidSeconds: 3600},
		"valid_seconds too small": {AllowedSources: []string{"10.0.0.0/8"}, ValidSeconds: 59},
		"valid_seconds too large": {AllowedSources: []string{"10.0.0.0/8"}, ValidSeconds: 604801},
		"bad CA":                  {ClientCAPEM: "garbage", ValidSeconds: 3600},
		"too many sources":        {AllowedSources: manyCIDRs(1025), ValidSeconds: 3600},
	}
	for name, p := range cases {
		wantCode(t, name, c.PutIngressPolicy(ctx, p), sdk.CodeInvalid)
	}
	if got, _ := core.IngressPolicy(); !slices.Equal(got.AllowedSources, ok.AllowedSources) {
		t.Fatal("a refused policy must not replace the current one")
	}
	if err := c.PutIngressPolicy(ctx, sdk.IngressPolicy{AllowedSources: manyCIDRs(1024), ValidSeconds: 60}); err != nil {
		t.Fatalf("1024 entries are allowed: %v", err)
	}

	if err := c.DeleteIngressPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if _, has := core.IngressPolicy(); has {
		t.Fatal("policy still there")
	}
	if err := c.DeleteIngressPolicy(ctx); err != nil {
		t.Fatalf("removing something that does not exist succeeds (section 3): %v", err)
	}
}

func manyCIDRs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	return out
}

func TestIngressPolicyEmptyListIsSentAsEmptyList(t *testing.T) {
	b := mustJSON(t, sdk.IngressPolicy{AllowedSources: []string{}, ValidSeconds: 60})
	if !strings.Contains(string(b), `"allowed_sources":[]`) {
		t.Fatalf("an empty non-nil list must stay on the wire: %s", b)
	}
	b = mustJSON(t, sdk.IngressPolicy{ValidSeconds: 60})
	if strings.Contains(string(b), "allowed_sources") {
		t.Fatalf("a nil list must be left out: %s", b)
	}
}

func TestClientCertificates(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	cert, err := c.NewClientCertificate(ctx, sdk.ClientCertificateRequest{CommonName: "origin-pull", ValidSeconds: 7776000})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(cert.CertificatePEM))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || leaf.Subject.CommonName != "origin-pull" || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("certificate: %v %+v", err, leaf)
	}
	if !strings.Contains(cert.PrivateKeyPEM, "PRIVATE KEY") || cert.CAPEM == "" || cert.NotAfter.Location() != time.UTC {
		t.Fatalf("answer: %+v", cert)
	}
	if got := core.ClientCertificateRequests(); len(got) != 1 || got[0].ValidSeconds != 7776000 {
		t.Fatalf("recorded requests: %+v", got)
	}
	_, err = c.NewClientCertificate(ctx, sdk.ClientCertificateRequest{ValidSeconds: 60})
	wantCode(t, "no common name", err, sdk.CodeInvalid)
}

func TestClientFirewallSources(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	set := sdk.FirewallSources{CIDRs: []string{"173.245.48.0/20"}, ValidSeconds: 86400}
	if err := c.PutFirewallSources(ctx, "edge", set); err != nil {
		t.Fatal(err)
	}
	if got := core.FirewallSources()["edge"]; !slices.Equal(got.CIDRs, set.CIDRs) {
		t.Fatalf("stored: %+v", core.FirewallSources())
	}
	wantCode(t, "empty set", c.PutFirewallSources(ctx, "edge", sdk.FirewallSources{ValidSeconds: 60}), sdk.CodeInvalid)
	wantCode(t, "bad cidr", c.PutFirewallSources(ctx, "edge", sdk.FirewallSources{CIDRs: []string{"x"}, ValidSeconds: 60}), sdk.CodeInvalid)
	wantCode(t, "bad name", c.PutFirewallSources(ctx, "../x", set), sdk.CodeInvalid)
	wantCode(t, "bad name on delete", c.DeleteFirewallSources(ctx, "A B"), sdk.CodeInvalid)
	if err := c.DeleteFirewallSources(ctx, "edge"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteFirewallSources(ctx, "edge"); err != nil {
		t.Fatalf("removing something that does not exist succeeds (section 3): %v", err)
	}
}

func TestClientState(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	if err := c.PutState(ctx, "cursor", map[string]any{"page": 3}); err != nil {
		t.Fatal(err)
	}
	raw, err := c.GetState(ctx, "cursor")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]int
	if json.Unmarshal(raw, &got) != nil || got["page"] != 3 {
		t.Fatalf("value: %s", raw)
	}
	_ = c.PutState(ctx, "a.b-c_d", "x")
	keys, err := c.ListState(ctx)
	if err != nil || !slices.Equal(keys, []string{"a.b-c_d", "cursor"}) {
		t.Fatalf("keys: %v %v", keys, err)
	}
	_, err = c.GetState(ctx, "nothing")
	wantCode(t, "missing key", err, sdk.CodeNotFound)
	for _, k := range []string{"", "Upper", "-lead", "has space", "a/b", strings.Repeat("a", 65)} {
		wantCode(t, "key "+k, c.PutState(ctx, k, 1), sdk.CodeInvalid)
	}
	if err := c.PutState(ctx, strings.Repeat("a", 64), 1); err != nil {
		t.Fatalf("a 64 character key is valid: %v", err)
	}
	if err := c.DeleteState(ctx, "cursor"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteState(ctx, "cursor"); err != nil {
		t.Fatalf("removing something that does not exist succeeds (section 3): %v", err)
	}
}

func TestClientStateLimits(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := t.Context()
	// A value of exactly 64 KiB is stored; one byte more is refused.
	fits := strings.Repeat("x", 64<<10-2) // plus the two quotes
	if err := c.PutState(ctx, "big", fits); err != nil {
		t.Fatalf("64 KiB value: %v", err)
	}
	wantCode(t, "65 KiB value", c.PutState(ctx, "big", fits+"y"), sdk.CodeInvalid)
	wantCode(t, "over 1 MiB (client side)", c.PutState(ctx, "huge", strings.Repeat("x", sdk.MaxBodyBytes)), sdk.CodeInvalid)
	for i := 1; i < 64; i++ { // "big" is key number one
		if err := c.PutState(ctx, fmt.Sprintf("k%d", i), i); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	wantCode(t, "65th key", c.PutState(ctx, "one-more", 1), sdk.CodeConflict)
	if err := c.PutState(ctx, "k1", "changed"); err != nil {
		t.Fatalf("replacing an existing key at the limit: %v", err)
	}
}

func TestClientCapabilityDenied(t *testing.T) {
	core := newCore(t, func(o *sdktest.Options) { o.Granted = []string{} })
	c := newClient(t, core)
	ctx := t.Context()
	_, err := c.Domains(ctx)
	wantCode(t, "domains", err, sdk.CodeCapabilityDenied)
	wantCode(t, "put policy", c.PutIngressPolicy(ctx, sdk.IngressPolicy{ValidSeconds: 60}), sdk.CodeCapabilityDenied)
	wantCode(t, "delete policy", c.DeleteIngressPolicy(ctx), sdk.CodeCapabilityDenied)
	_, err = c.NewClientCertificate(ctx, sdk.ClientCertificateRequest{CommonName: "x", ValidSeconds: 60})
	wantCode(t, "client certificate", err, sdk.CodeCapabilityDenied)
	set := sdk.FirewallSources{CIDRs: []string{"10.0.0.0/8"}, ValidSeconds: 60}
	wantCode(t, "put firewall", c.PutFirewallSources(ctx, "x", set), sdk.CodeCapabilityDenied)
	wantCode(t, "delete firewall", c.DeleteFirewallSources(ctx, "x"), sdk.CodeCapabilityDenied)
	// Calls without a capability still work.
	if err := c.SetStatus(ctx, sdk.StateOK, "fine"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Config(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.PutState(ctx, "k", 1); err != nil {
		t.Fatal(err)
	}
}

func TestClientCapabilityIsPerCall(t *testing.T) {
	core := newCore(t, func(o *sdktest.Options) { o.Granted = []string{sdk.CapDomainsRead} })
	c := newClient(t, core)
	if _, err := c.Domains(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "policy", c.PutIngressPolicy(t.Context(), sdk.IngressPolicy{ValidSeconds: 60}), sdk.CodeCapabilityDenied)
}

func TestErrorCodesAndStatuses(t *testing.T) {
	table := map[sdk.Code]int{
		sdk.CodeInvalid: 400, sdk.CodeCapabilityDenied: 403, sdk.CodeNotFound: 404, sdk.CodeConflict: 409,
		sdk.CodeNotApplicable: 422, sdk.CodeUnsupportedVersion: 426, sdk.CodeUnavailable: 503, sdk.CodeFailed: 500,
	}
	for code, status := range table {
		if code.HTTPStatus() != status || !code.Known() {
			t.Errorf("%s: status %d, known %v", code, code.HTTPStatus(), code.Known())
		}
		// Over the wire through the client.
		c := serveUnix(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(fmt.Sprintf(`{"code":%q,"message":"m","retry_after_seconds":30,"supported":["0.1"],"extra":1}`, code)))
		})
		_, err := c.Config(t.Context())
		var e *sdk.Error
		if !errors.As(err, &e) || e.Code != code || e.Message != "m" || e.RetryAfterSeconds != 30 || !slices.Equal(e.Supported, []string{"0.1"}) {
			t.Errorf("%s: decoded %+v (%v)", code, e, err)
		}
	}
	if sdk.Code("nope").Known() || sdk.Code("nope").HTTPStatus() != 500 {
		t.Error("an unknown code is a permanent failure")
	}
}

func TestErrorFallbacks(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   sdk.Code
	}{
		{503, "<html>proxy</html>", sdk.CodeUnavailable},
		{404, "", sdk.CodeNotFound},
		{418, "teapot", sdk.CodeInvalid},
		{502, "bad gateway", sdk.CodeFailed},
		{500, `{"code":"made_up","message":"x"}`, sdk.CodeFailed},
		{400, `{"code":"made_up","message":"x"}`, sdk.CodeInvalid},
	}
	for _, c := range cases {
		cl := serveUnix(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		})
		_, err := cl.Config(t.Context())
		wantCode(t, fmt.Sprintf("status %d", c.status), err, c.want)
		if c.body != "" && strings.Contains(err.Error(), c.body) {
			t.Errorf("the body of an unexpected answer must not be echoed: %v", err)
		}
	}
}

func TestClientBoundsAnswersAndMessages(t *testing.T) {
	c := serveUnix(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/plugin/v0/config" {
			_, _ = w.Write([]byte(`{"config":{"x":"` + strings.Repeat("a", sdk.MaxBodyBytes) + `"}}`))
			return
		}
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"code":"invalid","message":"` + strings.Repeat("m", 5000) + `"}`))
	})
	if _, err := c.Config(t.Context()); err == nil || sdk.IsCode(err, sdk.CodeFailed) {
		t.Fatalf("an answer over 1 MiB must be refused locally: %v", err)
	}
	_, err := c.Domains(t.Context())
	var e *sdk.Error
	if !errors.As(err, &e) || len(e.Message) > 1100 {
		t.Fatalf("message not bounded: %d", len(e.Message))
	}
}

func TestClientRequestID(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	ctx := sdk.WithRequestID(t.Context(), "req-42")
	_, _ = c.Config(ctx)
	_, _ = c.Config(t.Context())
	reqs := core.Requests()
	if len(reqs) != 2 || reqs[0].RequestID != "req-42" || reqs[1].RequestID != "" {
		t.Fatalf("requests: %+v", reqs)
	}
}

func TestClientCancelAndDeadline(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	core.Stall("/domains", true)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Domains(ctx)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("want a deadline error, got %v after %v", err, time.Since(start))
	}
}

func TestClientTransportError(t *testing.T) {
	c := sdk.CoreClient(emptyDir(t)) // no socket there
	_, err := c.Config(t.Context())
	var e *sdk.Error
	if err == nil || errors.As(err, &e) {
		t.Fatalf("a connection failure is not a protocol error: %v", err)
	}
}

func TestConfigAccessors(t *testing.T) {
	var cfg sdk.Config
	if err := json.Unmarshal([]byte(`{"s":"x","b":true,"n":5,"f":1.5,"l":["a","b",3],"missing":null}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Text("s") != "x" || !cfg.Bool("b") || cfg.Int("n") != 5 || cfg.Int("f") != 0 ||
		!slices.Equal(cfg.StringList("l"), []string{"a", "b"}) || cfg.Text("b") != "" || cfg.StringList("nope") != nil {
		t.Fatalf("accessors: %+v", cfg)
	}
}

func TestArgsUnmarshal(t *testing.T) {
	var r sdk.ActionRequest
	if err := json.Unmarshal([]byte(`{"args":{"zone":"example.com","strict":true,"n":3}}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Args["zone"] != "example.com" || r.Args["strict"] != "true" || r.Args["n"] != "3" {
		t.Fatalf("args: %v", r.Args)
	}
	if err := json.Unmarshal([]byte(`{"args":{"x":{"a":1}}}`), &r); err == nil {
		t.Fatal("a nested value is not an argument")
	}
}

func TestProviderWireNames(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{sdk.DNSChallenge{Host: "h", FQDN: "f", Value: "v"}, `{"host":"h","fqdn":"f","value":"v"}`},
		{sdk.SignRequest{Host: "h", CSRPEM: "c"}, `{"host":"h","csr_pem":"c"}`},
		{sdk.SignResponse{ChainPEM: "c"}, `{"chain_pem":"c"}`},
		{sdk.EdgeRequest{ServerID: "s", Hosts: []sdk.EdgeHost{}, Address: "192.0.2.1"}, `{"server_id":"s","hosts":[],"address":"192.0.2.1"}`},
		{sdk.EdgeRequest{ServerID: "s", Hosts: []sdk.EdgeHost{}}, `{"server_id":"s","hosts":[]}`},
	} {
		if got := string(mustJSON(t, c.v)); got != c.want {
			t.Errorf("%T: %s, want %s", c.v, got, c.want)
		}
	}
}

func TestClientProxyWake(t *testing.T) {
	var gotPath, gotBody string
	status := 200
	body := `{"ready":true}`
	c := serveUnix(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotPath, gotBody = r.Method+" "+r.URL.Path, string(b)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	ctx := t.Context()
	a, err := c.ProxyWake(ctx, "r-1")
	if err != nil || !a.Ready {
		t.Fatalf("200: %+v, %v", a, err)
	}
	if gotPath != "POST "+sdk.PathWake || gotBody != `{"id":"r-1"}` {
		t.Errorf("request: %s %s", gotPath, gotBody)
	}
	for _, st := range []int{503, 504} {
		status, body = st, `{"ready":false,"reason":"wake_timeout","message":"slow"}`
		a, err = c.ProxyWake(ctx, "r-1")
		if err != nil || a.Ready || a.Reason != sdk.ReasonWakeTimeout || a.Message != "slow" {
			t.Errorf("%d: %+v, %v", st, a, err)
		}
	}
	status, body = 404, `{"code":"not_found","message":"no such route"}`
	if _, err = c.ProxyWake(ctx, "r-1"); err == nil {
		t.Error("404: want an error")
	}
	status, body = 200, `not json`
	if _, err = c.ProxyWake(ctx, "r-1"); err == nil {
		t.Error("bad body: want an error")
	}
}
