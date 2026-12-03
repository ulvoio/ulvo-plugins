package sdk_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// secretManifest has three secret fields (a string, a number, a short
// string) and one plain field.
var secretManifest = func() sdktest.Manifest {
	m := testManifest
	m.Config = []sdktest.ConfigField{
		{Name: "api_token", Type: "secret"}, {Name: "pin", Type: "secret"},
		{Name: "short", Type: "secret"}, {Name: "zone", Type: "string"},
	}
	return m
}()

func secretCore(t *testing.T) *sdktest.Core {
	t.Helper()
	return newCore(t, func(o *sdktest.Options) {
		o.Manifest = secretManifest
		o.Config = map[string]any{"api_token": "secret-value-123", "pin": 8675309, "short": "xy7", "zone": "example.com"}
	})
}

const leakyAction = "token=secret-value-123 pin=8675309 zone=example.com"

func TestRedactionIsLimitedToSecretFieldsAndCoversEveryChannel(t *testing.T) {
	var statusMsg guard[string]
	p := basePlugin()
	p.DNS = dnsStub{present: func(ctx context.Context, c sdk.DNSChallenge) error {
		switch c.Host {
		case "plain":
			return errors.New("zone example.com not found; token secret-value-123 pin 8675309 short xy7")
		case "typed":
			return &sdk.Error{Code: sdk.CodeConflict, Message: "bad token secret-value-123", RetryAfterSeconds: 7}
		case "log":
			sdk.Logger(ctx).Info("calling the provider", "token", "secret-value-123", "zone", "example.com")
			return nil
		case "status":
			return sdk.ClientFrom(ctx).SetStatus(ctx, sdk.StateDegraded, statusMsg.get())
		}
		return nil
	}}
	p.Actions = map[string]sdk.Action{"say": func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
		return out.Line(leakyAction)
	}}
	core := secretCore(t)
	run := core.StartReady(p)
	ctx := t.Context()
	present := func(v string) error {
		return core.DNSPresent(ctx, chal(v))
	}

	err := present("plain")
	if err == nil || !strings.Contains(err.Error(), "zone example.com not found") {
		t.Fatalf("a plain word that is not a secret must stay: %v", err)
	}
	for _, s := range []string{"secret-value-123", "8675309"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("secret %q in a plain error: %v", s, err)
		}
	}
	if !strings.Contains(err.Error(), "xy7") {
		t.Errorf("a secret shorter than 4 characters is not removed (documented): %v", err)
	}

	err = present("typed")
	var e *sdk.Error
	if !errors.As(err, &e) || e.Code != sdk.CodeConflict || e.RetryAfterSeconds != 7 || strings.Contains(e.Message, "secret-value-123") {
		t.Errorf("an *Error message is redacted too: %+v", e)
	}

	if err := present("log"); err != nil {
		t.Fatal(err)
	}
	if log := run.Log(); strings.Contains(log, "secret-value-123") || !strings.Contains(log, "[redacted]") || !strings.Contains(log, "example.com") {
		t.Errorf("log: %s", log)
	}

	statusMsg.set("using secret-value-123 and pin 8675309")
	if err := present("status"); err != nil {
		t.Fatal(err)
	}
	if s, _ := core.Status(); strings.Contains(s.Message, "secret-value-123") || strings.Contains(s.Message, "8675309") {
		t.Errorf("status message: %q", s.Message)
	}

	lines, err := core.Action(ctx, "say", nil)
	if err != nil || len(lines) != 1 || strings.Contains(lines[0], "secret-value-123") || strings.Contains(lines[0], "8675309") ||
		!strings.Contains(lines[0], "zone=example.com") {
		t.Errorf("action output: %v %v", lines, err)
	}
}

func TestRedactionFollowsConfigurationChanges(t *testing.T) {
	var fromPoll guard[string]
	p := basePlugin()
	p.Tick = func(ctx context.Context) error {
		cr, err := sdk.ClientFrom(ctx).Config(ctx) // learns the polled configuration
		fromPoll.set(cr.Config.Text("api_token"))
		return err
	}
	p.DNS = dnsStub{present: func(_ context.Context, c sdk.DNSChallenge) error { return errors.New("failed with " + c.Host) }}
	core := secretCore(t)
	core.StartReady(p)
	ctx := t.Context()
	leak := func(v string) string {
		err := core.DNSPresent(ctx, chal(v))
		if err == nil {
			t.Fatal("want an error")
		}
		return err.Error()
	}
	if m := leak("secret-value-123"); strings.Contains(m, "secret-value-123") {
		t.Errorf("hello secret: %s", m)
	}
	// config-changed brings a new token; the old one stays hidden as well.
	if err := core.ConfigChanged(ctx, map[string]any{"api_token": "brand-new-token-77"}, 2); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"brand-new-token-77", "secret-value-123"} {
		if m := leak(v); strings.Contains(m, v) {
			t.Errorf("after config-changed %q: %s", v, m)
		}
	}
	// A new value that only GET /config shows is learned too.
	core.SetConfig(map[string]any{"api_token": "polled-secret-999"}, 3)
	if err := core.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if fromPoll.get() != "polled-secret-999" {
		t.Fatalf("Client.Config returned %q", fromPoll.get())
	}
	if m := leak("polled-secret-999"); strings.Contains(m, "polled-secret-999") {
		t.Errorf("after Client.Config: %s", m)
	}
}

func TestConfigAndHelloPrintWithoutSecrets(t *testing.T) {
	var got recorder[string]
	var cfgHandler recorder[sdk.Config]
	p := basePlugin()
	p.ConfigChanged = func(ctx context.Context, cfg sdk.Config, v int) error {
		cfgHandler.add(cfg)
		h, _ := sdk.HelloFrom(ctx)
		got.add(fmt.Sprintf("%v|%+v|%#v|%s|%v|%+v", cfg, cfg, cfg, cfg, h, h))
		return nil
	}
	core := secretCore(t)
	core.StartReady(p)
	if err := core.ConfigChanged(t.Context(), map[string]any{"api_token": "other-secret-456", "pin": 1234567, "zone": "example.org"}, 2); err != nil {
		t.Fatal(err)
	}
	if len(got.all()) != 2 {
		t.Fatalf("handler called %d times", len(got.all()))
	}
	for _, s := range got.all() {
		for _, secret := range []string{"secret-value-123", "other-secret-456", "8675309", "1234567"} {
			if strings.Contains(s, secret) {
				t.Errorf("secret %q printed: %s", secret, s)
			}
		}
		if !strings.Contains(s, "[redacted]") || !strings.Contains(s, "example.") {
			t.Errorf("print form: %s", s)
		}
	}
	// Real values are still readable through the accessors.
	if cfgHandler.all()[1].Text("api_token") != "other-secret-456" || cfgHandler.all()[1].Int("pin") != 1234567 {
		t.Fatal("the accessors must return the real values")
	}

	// slog, in both handlers, and with the response types.
	cfg := cfgHandler.all()[0]
	resp := sdk.HelloResponse{Protocol: "0.1", Config: cfg, SecretFields: []string{"api_token"}}
	for name, h := range map[string]func(*bytes.Buffer) slog.Handler{
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var b bytes.Buffer
		l := slog.New(h(&b))
		l.Info("x", "config", cfg, "hello", resp, "cfgresp", sdk.ConfigResponse{Config: cfg})
		if strings.Contains(b.String(), "secret-value-123") || strings.Contains(b.String(), "8675309") {
			t.Errorf("%s handler printed a secret: %s", name, b.String())
		}
	}
}

func TestNewConfigAndZeroConfig(t *testing.T) {
	c := sdk.NewConfig(map[string]any{"a": "visible", "t": "hidden-value", "l": []any{"x1234", "y5678"}}, "t", "l")
	s := fmt.Sprint(c)
	if strings.Contains(s, "hidden-value") || strings.Contains(s, "x1234") || !strings.Contains(s, "visible") {
		t.Fatal(s)
	}
	var zero sdk.Config
	if zero.Text("x") != "" || zero.Bool("x") || zero.Int("x") != 0 || zero.StringList("x") != nil || fmt.Sprint(zero) != "map[]" {
		t.Fatalf("zero value: %v", zero)
	}
	if b, _ := json.Marshal(zero); string(b) != "{}" {
		t.Fatalf("zero JSON: %s", b)
	}
	if err := json.Unmarshal([]byte(`[1]`), &zero); err == nil {
		t.Fatal("a list is not a configuration")
	}
}

func TestPanicInFirstConfigurationIsRecovered(t *testing.T) {
	p := basePlugin()
	p.ConfigChanged = func(context.Context, sdk.Config, int) error { panic("the token is secret-value-123") }
	core := secretCore(t)
	run := core.Start(p)
	err, exited := run.Exited(5 * time.Second)
	if !exited || err == nil || strings.Contains(err.Error(), "secret-value-123") {
		t.Fatalf("exited=%v err=%v", exited, err)
	}
	if strings.Contains(run.Log(), "secret-value-123") {
		t.Fatalf("log: %s", run.Log())
	}
	if s, ok := core.Status(); !ok || s.State != sdk.StateFailing || strings.Contains(s.Message, "secret-value-123") {
		t.Fatalf("status: %+v", s)
	}
	if _, err := os.Lstat(filepath.Join(core.Dir(), sdk.PluginSocket)); !os.IsNotExist(err) {
		t.Fatalf("plugin.sock left behind: %v", err)
	}
}

func TestHelloFromGivesTheWholeAnswer(t *testing.T) {
	var inConfig, inTick recorder[sdk.HelloResponse]
	p := basePlugin()
	p.ConfigChanged = func(ctx context.Context, _ sdk.Config, _ int) error {
		h, ok := sdk.HelloFrom(ctx)
		if !ok {
			t.Error("no hello in the first ConfigChanged call")
		}
		inConfig.add(h)
		return nil
	}
	p.Tick = func(ctx context.Context) error {
		h, _ := sdk.HelloFrom(ctx)
		inTick.add(h)
		return nil
	}
	core := newCore(t, func(o *sdktest.Options) {
		o.Granted = []string{sdk.CapDNS, sdk.CapDomainsRead}
		o.TickSeconds = 120
		o.ConfigVersion = 4
	})
	core.StartReady(p)
	if err := core.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, h := range []sdk.HelloResponse{inConfig.all()[0], inTick.all()[0]} {
		if h.Protocol != "0.4" || h.Server.TickSeconds != 120 || h.Server.PodosVersion == "" || h.ConfigVersion != 4 ||
			!slices.Equal(h.Capabilities, []string{sdk.CapDNS, sdk.CapDomainsRead}) {
			t.Errorf("hello answer: %+v", h)
		}
	}
	if _, ok := sdk.HelloFrom(t.Context()); ok {
		t.Error("HelloFrom outside a handler must say so")
	}
}

func TestHelloSendsEmptyListsNotNull(t *testing.T) {
	core := newCore(t, nil)
	core.StartReady(sdk.Plugin{Name: "t-plugin", Version: "0.1.0"}) // implements nothing
	h := core.Hellos()[0]
	if h.ExtensionPoints == nil || len(h.ExtensionPoints) != 0 {
		t.Fatalf("extension_points must be [] and not null: %#v", h.ExtensionPoints)
	}
}

func TestChallengeShapes(t *testing.T) {
	var calls recorder[sdk.DNSChallenge]
	p := basePlugin()
	p.DNS = dnsStub{
		present: func(_ context.Context, c sdk.DNSChallenge) error { calls.add(c); return nil },
		cleanup: func(_ context.Context, c sdk.DNSChallenge) error { calls.add(c); return nil },
	}
	core := newCore(t, nil)
	core.StartReady(p)
	label := strings.Repeat("a", 63)
	long := strings.Repeat(label+".", 3) + "example.com" // 202 bytes
	tooLong := strings.Repeat(label+".", 4) + "example.com"
	good := []sdk.DNSChallenge{
		chal("app.example.com"),
		chal("*.example.com"),
		chal("a_b.example.com"),
		{Host: long, FQDN: sdk.ChallengePrefix + long, Value: goodValue},
		{Host: "app.example.com", FQDN: sdk.ChallengePrefix + "example.com", Value: "A-_" + goodValue[3:]},
	}
	for i, c := range good {
		if err := core.DNSPresent(t.Context(), c); err != nil {
			t.Errorf("good #%d present: %v", i, err)
		}
		if err := core.DNSCleanup(t.Context(), c); err != nil {
			t.Errorf("good #%d cleanup: %v", i, err)
		}
	}
	if n := len(calls.all()); n != 2*len(good) {
		t.Fatalf("handler calls: %d", n)
	}
	app := chal("app.example.com")
	bad := map[string]sdk.DNSChallenge{
		"no host":                     {FQDN: app.FQDN, Value: goodValue},
		"host with a trailing dot":    {Host: "app.example.com.", FQDN: app.FQDN, Value: goodValue},
		"host with a double wildcard": {Host: "*.*.example.com", FQDN: app.FQDN, Value: goodValue},
		"wildcard in the middle":      {Host: "a.*.example.com", FQDN: app.FQDN, Value: goodValue},
		"bare wildcard":               {Host: "*.", FQDN: app.FQDN, Value: goodValue},
		"host with a space":           {Host: "a b.example.com", FQDN: app.FQDN, Value: goodValue},
		"host too long":               {Host: tooLong, FQDN: app.FQDN, Value: goodValue},
		"empty label":                 {Host: "a..example.com", FQDN: app.FQDN, Value: goodValue},
		"no fqdn":                     {Host: app.Host, Value: goodValue},
		"fqdn without the prefix":     {Host: app.Host, FQDN: "app.example.com", Value: goodValue},
		"prefix without a dot":        {Host: app.Host, FQDN: "_acme-challenge", Value: goodValue},
		"fqdn is only the prefix":     {Host: app.Host, FQDN: sdk.ChallengePrefix, Value: goodValue},
		"fqdn with a trailing dot":    {Host: app.Host, FQDN: app.FQDN + ".", Value: goodValue},
		"fqdn with a wildcard":        {Host: app.Host, FQDN: sdk.ChallengePrefix + "*.example.com", Value: goodValue},
		"fqdn too long":               {Host: app.Host, FQDN: sdk.ChallengePrefix + tooLong, Value: goodValue},
		"fqdn label too long":         {Host: app.Host, FQDN: sdk.ChallengePrefix + label + "a.example.com", Value: goodValue},
		"fqdn with a newline":         {Host: app.Host, FQDN: app.FQDN + "\n", Value: goodValue},
		"fqdn with a non-ASCII byte":  {Host: app.Host, FQDN: sdk.ChallengePrefix + "ünï.example.com", Value: goodValue},
		"no value":                    {Host: app.Host, FQDN: app.FQDN},
		"value of 42 characters":      {Host: app.Host, FQDN: app.FQDN, Value: goodValue[:42]},
		"value of 44 characters":      {Host: app.Host, FQDN: app.FQDN, Value: goodValue + "A"},
		"value with padding":          {Host: app.Host, FQDN: app.FQDN, Value: goodValue[:42] + "="},
		"value in standard base64":    {Host: app.Host, FQDN: app.FQDN, Value: goodValue[:42] + "+"},
		"value with a newline":        {Host: app.Host, FQDN: app.FQDN, Value: goodValue[:42] + "\n"},
	}
	for name, c := range bad {
		wantCode(t, "present, "+name, core.DNSPresent(t.Context(), c), sdk.CodeInvalid)
		wantCode(t, "cleanup, "+name, core.DNSCleanup(t.Context(), c), sdk.CodeInvalid)
	}
	if n := len(calls.all()); n != 2*len(good) {
		t.Fatalf("an invalid challenge reached the handler: %d calls", n)
	}
}

func TestSignRequestShapes(t *testing.T) {
	var calls recorder[sdk.SignRequest]
	p := basePlugin()
	p.Certificates = certStub(func(_ context.Context, r sdk.SignRequest) (sdk.SignResponse, error) {
		calls.add(r)
		return sdk.SignResponse{ChainPEM: "chain"}, nil
	})
	core := newCore(t, nil)
	core.StartReady(p)
	ctx := t.Context()

	for _, host := range []string{"app.example.com", "*.example.com"} {
		res, err := core.Sign(ctx, sdk.SignRequest{Host: host, CSRPEM: testCSR(t, host)})
		if err != nil || res.ChainPEM != "chain" {
			t.Errorf("sign %s: %+v %v", host, res, err)
		}
	}
	if n := len(calls.all()); n != 2 {
		t.Fatalf("handler calls: %d", n)
	}

	csr := testCSR(t, "app.example.com")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "app.example.com"}}, key)
	noNames := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	broken := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("not der")}))
	big := csr + strings.Repeat("\n", sdk.MaxCSRBytes) // valid, but over 4 KiB
	bad := map[string]sdk.SignRequest{
		"no host":                     {CSRPEM: csr},
		"host that is not a name":     {Host: "a b", CSRPEM: csr},
		"host with a trailing dot":    {Host: "app.example.com.", CSRPEM: csr},
		"no request":                  {Host: "app.example.com"},
		"text, not PEM":               {Host: "app.example.com", CSRPEM: "garbage"},
		"a request of another name":   {Host: "app.example.com", CSRPEM: testCSR(t, "other.example.com")},
		"a request of two names":      {Host: "app.example.com", CSRPEM: testCSR(t, "app.example.com", "other.example.com")},
		"the host twice":              {Host: "app.example.com", CSRPEM: testCSR(t, "app.example.com", "app.example.com")},
		"a request with no names":     {Host: "app.example.com", CSRPEM: noNames},
		"a wildcard asked for a name": {Host: "*.example.com", CSRPEM: csr},
		"two requests":                {Host: "app.example.com", CSRPEM: csr + csr},
		"a request and a certificate": {Host: "app.example.com", CSRPEM: csr + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}))},
		"a block that is no request":  {Host: "app.example.com", CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))},
		"a request that is broken":    {Host: "app.example.com", CSRPEM: broken},
		"a request over 4 KiB":        {Host: "app.example.com", CSRPEM: big},
	}
	for name, r := range bad {
		_, err := core.Sign(ctx, r)
		wantCode(t, "sign, "+name, err, sdk.CodeInvalid)
	}
	if n := len(calls.all()); n != 2 {
		t.Fatalf("an invalid request reached the handler: %d calls", n)
	}
	// Trailing blanks after one request are not a second request.
	if _, err := core.Sign(ctx, sdk.SignRequest{Host: "app.example.com", CSRPEM: csr + "\n\n"}); err != nil {
		t.Errorf("a request with trailing blanks: %v", err)
	}
}

func TestChainLimit(t *testing.T) {
	var size guard[int]
	p := basePlugin()
	p.Certificates = certStub(func(context.Context, sdk.SignRequest) (sdk.SignResponse, error) {
		return sdk.SignResponse{ChainPEM: strings.Repeat("c", size.get())}, nil
	})
	core := newCore(t, nil)
	core.StartReady(p)
	req := sdk.SignRequest{Host: "app.example.com", CSRPEM: testCSR(t, "app.example.com")}
	size.set(sdk.MaxChainBytes)
	if res, err := core.Sign(t.Context(), req); err != nil || len(res.ChainPEM) != sdk.MaxChainBytes {
		t.Fatalf("a chain of exactly 16 KiB is allowed: %v", err)
	}
	size.set(sdk.MaxChainBytes + 1)
	_, err := core.Sign(t.Context(), req)
	wantCode(t, "chain over 16 KiB", err, sdk.CodeFailed)
}

func TestHookDeadlines(t *testing.T) {
	deadlines := map[string]time.Duration{}
	var mu sync.Mutex
	note := func(name string, ctx context.Context) {
		d, _ := ctx.Deadline()
		mu.Lock()
		deadlines[name] = time.Until(d)
		mu.Unlock()
	}
	p := basePlugin()
	p.DNS = dnsStub{
		present: func(ctx context.Context, _ sdk.DNSChallenge) error { note("present", ctx); return nil },
		cleanup: func(ctx context.Context, _ sdk.DNSChallenge) error { note("cleanup", ctx); return nil },
	}
	p.Certificates = certStub(func(ctx context.Context, _ sdk.SignRequest) (sdk.SignResponse, error) {
		note("sign", ctx)
		return sdk.SignResponse{ChainPEM: "c"}, nil
	})
	core := newCore(t, nil)
	core.StartReady(p)
	_ = core.DNSPresent(t.Context(), chal("app.example.com"))
	_ = core.DNSCleanup(t.Context(), chal("app.example.com"))
	_, _ = core.Sign(t.Context(), sdk.SignRequest{Host: "app.example.com", CSRPEM: testCSR(t, "app.example.com")})
	for name, want := range map[string]time.Duration{"present": 120 * time.Second, "cleanup": 60 * time.Second, "sign": 60 * time.Second} {
		mu.Lock()
		got := deadlines[name]
		mu.Unlock()
		if got <= want-10*time.Second || got > want {
			t.Errorf("%s: deadline %v, want about %v", name, got, want)
		}
	}
}

func TestStreamedAnswerHasNDJSONContentType(t *testing.T) {
	p := basePlugin()
	p.Actions = map[string]sdk.Action{"hi": func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error { return out.Line("hi") }}
	core := newCore(t, nil)
	core.StartReady(p)
	resp, err := core.Raw(t.Context(), "POST", sdk.HookPrefix+"/action/hi", nil, []byte(`{"args":{}}`))
	if err != nil || resp.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("%v %v", err, resp)
	}
	// Plain answers stay application/json.
	resp, _ = core.Raw(t.Context(), "GET", sdk.HookPrefix+"/health", nil, nil)
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("health: %v", resp.Header)
	}
}

func TestClientCertificateValidSecondsRange(t *testing.T) {
	core := newCore(t, nil)
	c := newClient(t, core)
	for _, v := range []int{0, 60, 3599, 31536001} {
		_, err := c.NewClientCertificate(t.Context(), sdk.ClientCertificateRequest{CommonName: "x", ValidSeconds: v})
		wantCode(t, fmt.Sprintf("valid_seconds %d", v), err, sdk.CodeInvalid)
	}
	for _, v := range []int{3600, 7776000, 31536000} {
		if _, err := c.NewClientCertificate(t.Context(), sdk.ClientCertificateRequest{CommonName: "x", ValidSeconds: v}); err != nil {
			t.Errorf("valid_seconds %d: %v", v, err)
		}
	}
}

func TestEmptyRequestBodyMeansEmptyObject(t *testing.T) {
	core := newCore(t, nil)
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", filepath.Join(core.Dir(), sdk.CoreSocket))
	}}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://core/plugin/v0/state/empty", nil)
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	_ = resp.Body.Close()
	if v, ok := core.State("empty"); !ok || string(v) != "{}" {
		t.Fatalf("stored %q", v)
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	core := newCore(t, nil)
	run := core.StartWith(basePlugin(), sdk.Options{BodyReadTimeout: 200 * time.Millisecond})
	if err := run.WaitReady(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", filepath.Join(core.Dir(), sdk.PluginSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The header promises 100 bytes; only one arrives.
	_, _ = conn.Write([]byte("POST /hook/v0/tick HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 400") {
		t.Fatalf("want a 400 answer after the body timeout, got %q %v", buf[:n], err)
	}
}

func TestActionWriterRefusesLinesAfterTheActionEnded(t *testing.T) {
	late := make(chan error, 1)
	proceed := make(chan struct{})
	p := basePlugin()
	p.Actions = map[string]sdk.Action{"leaves": func(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
		go func() {
			<-proceed
			late <- out.Line("too late")
		}()
		return out.Line("first")
	}}
	core := newCore(t, nil)
	core.StartReady(p)
	lines, err := core.Action(t.Context(), "leaves", nil)
	if err != nil || !slices.Equal(lines, []string{"first"}) {
		t.Fatalf("%v %v", lines, err)
	}
	close(proceed)
	select {
	case err := <-late:
		if err == nil {
			t.Fatal("a line written after the action ended must be refused")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer")
	}
}
