package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

func TestSocketIsPrivateAndNothingElseIsLeftBehind(t *testing.T) {
	core := newCore(t, nil)
	// A stale socket (or file) from an earlier run must be replaced.
	if err := os.WriteFile(filepath.Join(core.Dir(), sdk.PluginSocket), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	core.StartReady(basePlugin())
	fi, err := os.Lstat(filepath.Join(core.Dir(), sdk.PluginSocket))
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("plugin.sock: %v %v", fi, err)
	}
	entries, _ := os.ReadDir(core.Dir())
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"core.sock", "plugin.sock"}) {
		t.Fatalf("directory holds %v; the private staging directory must be gone", names)
	}
}

func TestSocketRemovedOnShutdown(t *testing.T) {
	core := newCore(t, nil)
	run := core.StartReady(basePlugin())
	if err := run.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(core.Dir(), sdk.PluginSocket)); !os.IsNotExist(err) {
		t.Fatalf("plugin.sock must be removed: %v", err)
	}
}

func TestAllHooksSuccess(t *testing.T) {
	var (
		cfgs    recorder[string]
		present recorder[sdk.DNSChallenge]
		cleaned recorder[sdk.DNSChallenge]
		conv    recorder[sdk.ConvergeRequest]
		signs   recorder[sdk.SignRequest]
		ticks   recorder[int]
	)
	p := basePlugin()
	p.ConfigChanged = func(_ context.Context, cfg sdk.Config, v int) error {
		cfgs.add(cfg.Text("api_token") + "@" + string(rune('0'+v)))
		return nil
	}
	p.Tick = func(ctx context.Context) error { ticks.add(1); return nil }
	p.DNS = dnsStub{
		present: func(_ context.Context, c sdk.DNSChallenge) error { present.add(c); return nil },
		cleanup: func(_ context.Context, c sdk.DNSChallenge) error { cleaned.add(c); return nil },
		converge: func(_ context.Context, r sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
			conv.add(r)
			return sdk.ConvergeResponse{Records: []sdk.RecordResult{{Name: r.Records[0].Name, Type: "A", State: "ok", Proxied: true}}}, nil
		},
	}
	p.Certificates = certStub(func(_ context.Context, r sdk.SignRequest) (sdk.SignResponse, error) {
		signs.add(r)
		return sdk.SignResponse{ChainPEM: "chain", NotAfter: time.Date(2041, 11, 10, 0, 0, 0, 0, time.UTC), PubliclyTrusted: false}, nil
	})
	core := newCore(t, func(o *sdktest.Options) { o.ConfigVersion = 3 })
	core.StartReady(p)
	ctx := t.Context()

	// The first configuration arrives from hello, before any hook.
	if got := cfgs.all(); !slices.Equal(got, []string{"secret-value-123@3"}) {
		t.Fatalf("initial config: %v", got)
	}
	if err := core.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if err := core.ConfigChanged(ctx, map[string]any{"api_token": "other-value-456"}, 4); err != nil {
		t.Fatal(err)
	}
	if got := cfgs.all(); len(got) != 2 || got[1] != "other-value-456@4" {
		t.Fatalf("config-changed: %v", got)
	}
	if err := core.Tick(ctx); err != nil || len(ticks.all()) != 1 {
		t.Fatalf("tick: %v", err)
	}
	ch := sdk.DNSChallenge{OperationID: "7f3c", FQDN: "_acme-challenge.app.example.com.", Value: "gfj9Xq"}
	if err := core.DNSPresent(ctx, ch); err != nil || present.all()[0] != ch {
		t.Fatalf("present: %v %+v", err, present.all())
	}
	if err := core.DNSCleanup(ctx, ch); err != nil || cleaned.all()[0] != ch {
		t.Fatalf("cleanup: %v", err)
	}
	req := sdk.ConvergeRequest{OperationID: "a91e", Records: []sdk.Record{{Name: "app.example.com.", Type: "A", Value: "203.0.113.10"}}}
	res, err := core.DNSConverge(ctx, req)
	if err != nil || len(res.Records) != 1 || !res.Records[0].Proxied || res.Records[0].State != "ok" || !slices.Equal(conv.all()[0].Records, req.Records) {
		t.Fatalf("converge: %+v %v", res, err)
	}
	sres, err := core.Sign(ctx, sdk.SignRequest{OperationID: "c02b", Domains: []string{"app.example.com"}, CSRPEM: "pem"})
	if err != nil || sres.ChainPEM != "chain" || sres.NotAfter.Year() != 2041 || sres.PubliclyTrusted || signs.all()[0].Domains[0] != "app.example.com" {
		t.Fatalf("sign: %+v %v", sres, err)
	}
}

func TestActions(t *testing.T) {
	p := basePlugin()
	var got recorder[sdk.Args]
	p.Actions = map[string]sdk.Action{
		"check": func(ctx context.Context, args sdk.Args, out sdk.LineWriter) error {
			got.add(args)
			if err := out.Line("token is valid"); err != nil {
				return err
			}
			return out.Line("")
		},
		"fail": func(ctx context.Context, args sdk.Args, out sdk.LineWriter) error {
			_ = out.Line("about to fail")
			return sdk.Errorf(sdk.CodeConflict, "zone is locked")
		},
		"plain":  func(context.Context, sdk.Args, sdk.LineWriter) error { return errors.New("boom secret-value-123") },
		"panics": func(context.Context, sdk.Args, sdk.LineWriter) error { panic("secret-value-123") },
		"slow": func(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
			for i := 0; ; i++ {
				if err := out.Line("tick"); err != nil {
					return err
				}
				time.Sleep(5 * time.Millisecond)
			}
		},
	}
	core := newCore(t, nil)
	core.StartReady(p)
	ctx := t.Context()

	lines, err := core.Action(ctx, "check", map[string]string{"zone": "example.com"})
	if err != nil || !slices.Equal(lines, []string{"token is valid", ""}) || got.all()[0]["zone"] != "example.com" {
		t.Fatalf("check: %v %v %v", lines, err, got.all())
	}
	lines, err = core.Action(ctx, "fail", nil)
	wantCode(t, "fail", err, sdk.CodeConflict)
	if !slices.Equal(lines, []string{"about to fail"}) {
		t.Fatalf("output before the error line must be kept: %v", lines)
	}
	_, err = core.Action(ctx, "plain", nil)
	wantCode(t, "plain error", err, sdk.CodeFailed)
	if strings.Contains(err.Error(), "secret-value-123") {
		t.Fatalf("plain error leaks the configured value: %v", err)
	}
	_, err = core.Action(ctx, "panics", nil)
	wantCode(t, "panic", err, sdk.CodeFailed)
	if strings.Contains(err.Error(), "secret-value-123") {
		t.Fatalf("panic value leaks: %v", err)
	}
	_, err = core.Action(ctx, "nope", nil)
	wantCode(t, "unknown action", err, sdk.CodeNotFound)

	// The stream stops when the caller goes away.
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err = core.Action(cctx, "slow", nil)
	if err == nil {
		t.Fatal("slow action should have been cut by the caller's deadline")
	}
	// Raw check of the wire format: one JSON object per line, last is done.
	resp, err := core.Raw(ctx, "POST", sdk.HookPrefix+"/action/check", nil, []byte(`{"args":{}}`))
	if err != nil || resp.Status != 200 || string(resp.Body) != "{\"line\":\"token is valid\"}\n{\"line\":\"\"}\n{\"done\":true}\n" {
		t.Fatalf("stream: %v %d %q", err, resp.Status, resp.Body)
	}
}

func TestActionNamesAreValidated(t *testing.T) {
	core := newCore(t, nil)
	for _, name := range []string{"help", "Upper", "", "a b", "1a", strings.Repeat("a", 32)} {
		p := basePlugin()
		p.Actions = map[string]sdk.Action{name: func(context.Context, sdk.Args, sdk.LineWriter) error { return nil }}
		err := sdk.RunWith(t.Context(), p, sdk.Options{Dir: core.Dir()})
		if err == nil || !strings.Contains(err.Error(), "action") {
			t.Errorf("action name %q must be refused: %v", name, err)
		}
	}
}

func TestHealthFailure(t *testing.T) {
	p := basePlugin()
	var sick guard[bool]
	p.Health = func(context.Context) error {
		if sick.get() {
			return sdk.Errorf(sdk.CodeUnavailable, "database is down")
		}
		return nil
	}
	core := newCore(t, nil)
	core.StartReady(p)
	if err := core.Health(t.Context()); err != nil {
		t.Fatal(err)
	}
	sick.set(true)
	wantCode(t, "health", core.Health(t.Context()), sdk.CodeUnavailable)
}

func TestHandlerErrorsKeepTheirCode(t *testing.T) {
	codes := []sdk.Code{sdk.CodeInvalid, sdk.CodeCapabilityDenied, sdk.CodeNotFound, sdk.CodeConflict,
		sdk.CodeNotApplicable, sdk.CodeUnsupportedVersion, sdk.CodeUnavailable, sdk.CodeFailed}
	var cur guard[int]
	p := basePlugin()
	p.DNS = dnsStub{present: func(context.Context, sdk.DNSChallenge) error {
		return &sdk.Error{Code: codes[cur.get()], Message: "no good", RetryAfterSeconds: 30}
	}}
	core := newCore(t, nil)
	core.StartReady(p)
	for next := range codes {
		cur.set(next)
		ch := sdk.DNSChallenge{OperationID: "o", FQDN: "x.example.com.", Value: "v"}
		resp, err := core.Raw(t.Context(), "POST", sdk.HookPrefix+"/dns/present", nil, mustJSON(t, ch))
		if err != nil {
			t.Fatal(err)
		}
		var e sdk.Error
		if resp.Status != codes[next].HTTPStatus() || json.Unmarshal(resp.Body, &e) != nil ||
			e.Code != codes[next] || e.Message != "no good" || e.RetryAfterSeconds != 30 {
			t.Errorf("%s: status %d body %s", codes[next], resp.Status, resp.Body)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content type %q", ct)
		}
	}
}

func TestOtherErrorsBecomeFailedWithoutSecrets(t *testing.T) {
	var next guard[error]
	p := basePlugin()
	p.DNS = dnsStub{present: func(context.Context, sdk.DNSChallenge) error {
		if next.get() == nil {
			panic("token=secret-value-123")
		}
		return next.get()
	}}
	core := newCore(t, nil)
	core.StartReady(p)
	ch := sdk.DNSChallenge{OperationID: "o", FQDN: "x.example.com.", Value: "v"}
	for _, e := range []error{
		errors.New("GET https://api.example/zones?token=secret-value-123: 401"),
		nil, // panic
	} {
		next.set(e)
		err := core.DNSPresent(t.Context(), ch)
		wantCode(t, "plain error", err, sdk.CodeFailed)
		if strings.Contains(err.Error(), "secret-value-123") {
			t.Errorf("secret in message: %v", err)
		}
	}
	next.set(context.DeadlineExceeded)
	wantCode(t, "deadline", core.DNSPresent(t.Context(), ch), sdk.CodeUnavailable)
	next.set(context.Canceled)
	wantCode(t, "cancelled", core.DNSPresent(t.Context(), ch), sdk.CodeUnavailable)
}

func TestUnimplementedExtensionPointsAnswerNotFound(t *testing.T) {
	core := newCore(t, nil)
	core.StartReady(sdk.Plugin{Name: "t-plugin", Version: "0.1.0"})
	ctx := t.Context()
	ch := sdk.DNSChallenge{OperationID: "o", FQDN: "x.example.com.", Value: "v"}
	wantCode(t, "present", core.DNSPresent(ctx, ch), sdk.CodeNotFound)
	wantCode(t, "cleanup", core.DNSCleanup(ctx, ch), sdk.CodeNotFound)
	_, err := core.DNSConverge(ctx, sdk.ConvergeRequest{OperationID: "o"})
	wantCode(t, "converge", err, sdk.CodeNotFound)
	_, err = core.Sign(ctx, sdk.SignRequest{OperationID: "o", Domains: []string{"a"}, CSRPEM: "x"})
	wantCode(t, "sign", err, sdk.CodeNotFound)
	// General hooks work without handlers.
	for _, f := range []func() error{
		func() error { return core.Health(ctx) },
		func() error { return core.Tick(ctx) },
		func() error { return core.ConfigChanged(ctx, nil, 1) },
	} {
		if err := f(); err != nil {
			t.Error(err)
		}
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/hook/v0/nope"}, {"POST", "/hook/v0/health"}, {"GET", "/hook/v0/tick"},
		{"POST", "/other"}, {"GET", "/hook/v0/action/x"}, {"POST", "/hook/v0/action/x"}, {"POST", "/hook/v1/tick"},
	} {
		resp, err := core.Raw(ctx, c.method, c.path, nil, []byte(`{}`))
		if err != nil || resp.Status != 404 || !strings.Contains(string(resp.Body), `"not_found"`) {
			t.Errorf("%s %s: %v %+v", c.method, c.path, err, resp)
		}
	}
}

func TestBodyLimit(t *testing.T) {
	core := newCore(t, nil)
	core.StartReady(basePlugin())
	ctx := t.Context()
	over := []byte("{}" + strings.Repeat(" ", sdk.MaxBodyBytes-1)) // 1 MiB + 1 byte
	resp, err := core.Raw(ctx, "POST", sdk.HookPrefix+"/tick", nil, over)
	if err != nil || resp.Status != 400 || !strings.Contains(string(resp.Body), `"invalid"`) {
		t.Fatalf("oversized body: %v %+v", err, resp)
	}
	exact := []byte("{}" + strings.Repeat(" ", sdk.MaxBodyBytes-2)) // exactly 1 MiB
	resp, err = core.Raw(ctx, "POST", sdk.HookPrefix+"/tick", nil, exact)
	if err != nil || resp.Status != 200 {
		t.Fatalf("a body of exactly 1 MiB is allowed: %v %+v", err, resp)
	}
}

func TestAnswerLimit(t *testing.T) {
	p := basePlugin()
	p.DNS = dnsStub{converge: func(context.Context, sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
		return sdk.ConvergeResponse{Records: []sdk.RecordResult{{Name: strings.Repeat("a", sdk.MaxBodyBytes), Type: "A", State: "ok"}}}, nil
	}}
	core := newCore(t, nil)
	core.StartReady(p)
	_, err := core.DNSConverge(t.Context(), sdk.ConvergeRequest{OperationID: "o"})
	wantCode(t, "answer over 1 MiB", err, sdk.CodeFailed)
}

func TestUnknownFieldsAreIgnoredAndBadBodiesRefused(t *testing.T) {
	var got recorder[sdk.DNSChallenge]
	var cfg recorder[int]
	p := basePlugin()
	p.DNS = dnsStub{present: func(_ context.Context, c sdk.DNSChallenge) error { got.add(c); return nil }}
	p.ConfigChanged = func(_ context.Context, _ sdk.Config, v int) error { cfg.add(v); return nil }
	core := newCore(t, nil)
	core.StartReady(p)
	ctx := t.Context()
	post := func(path, body string) *sdktest.RawResponse {
		t.Helper()
		r, err := core.Raw(ctx, "POST", sdk.HookPrefix+path, nil, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := post("/dns/present", `{"operation_id":"o","fqdn":"a.example.com.","value":"v","future_field":{"x":[1]}}`)
	if r.Status != 200 || len(got.all()) != 1 {
		t.Fatalf("unknown field: %d %s", r.Status, r.Body)
	}
	if r := post("/config-changed", `{"config":{"a":1},"config_version":9,"new":true}`); r.Status != 200 || cfg.all()[len(cfg.all())-1] != 9 {
		t.Fatalf("config-changed with unknown field: %d %s", r.Status, r.Body)
	}
	if r := post("/tick", ``); r.Status != 200 {
		t.Fatalf("empty body for tick: %d", r.Status)
	}
	for name, body := range map[string]string{
		"not JSON":           `{"operation_id":`,
		"wrong type":         `{"operation_id":1}`,
		"no operation_id":    `{"fqdn":"a.example.com.","value":"v"}`,
		"no fqdn":            `{"operation_id":"o","value":"v"}`,
		"no value":           `{"operation_id":"o","fqdn":"a.example.com."}`,
		"operation_id large": `{"operation_id":"` + strings.Repeat("x", 129) + `","fqdn":"a.","value":"v"}`,
	} {
		if r := post("/dns/present", body); r.Status != 400 || !strings.Contains(string(r.Body), `"invalid"`) {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	if len(got.all()) != 1 {
		t.Fatal("an invalid request reached the handler")
	}
	if r := post("/dns/converge", `{"operation_id":"o","records":[{"name":"a.","type":"","value":"v"}]}`); r.Status != 400 {
		t.Errorf("converge with empty type: %d", r.Status)
	}
	if r := post("/certificates/sign", `{"operation_id":"o","domains":[],"csr_pem":"x"}`); r.Status != 404 {
		t.Errorf("sign on a plugin without certificates: %d", r.Status)
	}
}

func TestSignRequestsAreValidated(t *testing.T) {
	var calls recorder[int]
	p := basePlugin()
	p.Certificates = certStub(func(context.Context, sdk.SignRequest) (sdk.SignResponse, error) {
		calls.add(1)
		return sdk.SignResponse{}, nil
	})
	core := newCore(t, nil)
	core.StartReady(p)
	for _, r := range []sdk.SignRequest{
		{Domains: []string{"a"}, CSRPEM: "x"},
		{OperationID: "o", CSRPEM: "x"},
		{OperationID: "o", Domains: []string{"a"}},
	} {
		_, err := core.Sign(t.Context(), r)
		wantCode(t, "sign", err, sdk.CodeInvalid)
	}
	if len(calls.all()) != 0 {
		t.Fatal("invalid sign request reached the handler")
	}
}

func TestRequestIDPropagation(t *testing.T) {
	var seen recorder[string]
	p := basePlugin()
	p.Tick = func(ctx context.Context) error {
		seen.add(sdk.RequestID(ctx))
		_, err := sdk.ClientFrom(ctx).Domains(ctx)
		return err
	}
	core := newCore(t, nil)
	core.StartReady(p)
	if err := core.Tick(sdk.WithRequestID(t.Context(), "rid-123")); err != nil {
		t.Fatal(err)
	}
	reqs := core.Requests()
	last := reqs[len(reqs)-1]
	if last.Path != "/domains" || last.RequestID != "rid-123" {
		t.Fatalf("the plugin API call must carry the hook's request id: %+v", last)
	}
	// An id that is too long or has odd characters is not passed on.
	for _, id := range []string{strings.Repeat("a", 200), "has space"} {
		hdr := http.Header{sdk.HeaderRequestID: {id}}
		if r, err := core.Raw(t.Context(), "POST", sdk.HookPrefix+"/tick", hdr, []byte(`{}`)); err != nil || r.Status != 200 {
			t.Fatalf("%v %+v", err, r)
		}
	}
	reqs = core.Requests()
	for _, r := range reqs[len(reqs)-2:] {
		if r.RequestID != "" {
			t.Errorf("unsafe request id passed on: %q", r.RequestID)
		}
	}
	if got := seen.all(); len(got) != 3 || got[0] != "rid-123" {
		t.Fatalf("handler saw ids %v", got)
	}
}

func TestTickPublishesAndCapabilityDeniedPassesThrough(t *testing.T) {
	p := basePlugin()
	p.Tick = func(ctx context.Context) error {
		c := sdk.ClientFrom(ctx)
		if err := c.PutIngressPolicy(ctx, sdk.IngressPolicy{AllowedSources: []string{"10.0.0.0/8"}, ValidSeconds: 600}); err != nil {
			return err
		}
		if err := c.PutFirewallSources(ctx, "edge", sdk.FirewallSources{CIDRs: []string{"10.0.0.0/8"}, ValidSeconds: 600}); err != nil {
			return err
		}
		return c.SetStatus(ctx, sdk.StateOK, "published")
	}
	core := newCore(t, nil)
	core.StartReady(p)
	if err := core.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pol, ok := core.IngressPolicy(); !ok || pol.AllowedSources[0] != "10.0.0.0/8" {
		t.Fatalf("policy: %+v", pol)
	}
	if _, ok := core.FirewallSources()["edge"]; !ok {
		t.Fatal("firewall set not published")
	}
	if s, _ := core.Status(); s.Message != "published" {
		t.Fatalf("status %+v", s)
	}

	denied := newCore(t, func(o *sdktest.Options) { o.Granted = []string{} })
	denied.StartReady(p)
	wantCode(t, "tick without capability", denied.Tick(t.Context()), sdk.CodeCapabilityDenied)
}

func TestClosedConnectionCancelsHandler(t *testing.T) {
	entered := make(chan struct{})
	result := make(chan error, 1)
	p := basePlugin()
	p.DNS = dnsStub{present: func(ctx context.Context, _ sdk.DNSChallenge) error {
		close(entered)
		<-ctx.Done()
		result <- ctx.Err()
		return ctx.Err()
	}}
	core := newCore(t, nil)
	core.StartReady(p)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		_ = core.DNSPresent(ctx, sdk.DNSChallenge{OperationID: "o", FQDN: "a.example.com.", Value: "v"})
	}()
	<-entered
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handler context ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handler's context was not cancelled when the connection closed")
	}
}

func TestClosedConnectionCancelsPluginAPICall(t *testing.T) {
	result := make(chan error, 1)
	p := basePlugin()
	p.Tick = func(ctx context.Context) error {
		_, err := sdk.ClientFrom(ctx).Domains(ctx)
		result <- err
		return err
	}
	core := newCore(t, nil)
	core.StartReady(p)
	core.Stall("/domains", true)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { _ = core.Tick(ctx) }()
	eventually(t, "the plugin to call the core", func() bool {
		r := core.Requests()
		return len(r) > 0 && r[len(r)-1].Path == "/domains"
	})
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("the call should fail")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the plugin API call kept waiting after the hook's connection closed")
	}
}

func TestHooksWaitForTheFirstConfiguration(t *testing.T) {
	release := make(chan struct{})
	var ticked recorder[int]
	p := basePlugin()
	p.ConfigChanged = func(ctx context.Context, _ sdk.Config, _ int) error {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}
	p.Tick = func(context.Context) error { ticked.add(1); return nil }
	core := newCore(t, nil)
	run := core.Start(p)
	if err := core.WaitHello(t.Context()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		// The socket exists before hello; the hook waits for readiness.
		done <- core.Tick(t.Context())
	}()
	time.Sleep(200 * time.Millisecond)
	if len(ticked.all()) != 0 {
		t.Fatal("a hook ran before the first configuration was applied")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("tick: %v", err)
	}
	if err := run.WaitReady(5 * time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestSIGTERMStopsWithinTenSeconds(t *testing.T) {
	core := newCore(t, nil)
	run := core.StartReady(basePlugin())
	start := time.Now()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err, exited := run.Exited(10 * time.Second)
	if !exited || err != nil {
		t.Fatalf("exited=%v err=%v\nlog:\n%s", exited, err, run.Log())
	}
	if time.Since(start) >= 10*time.Second {
		t.Fatal("too slow")
	}
	if _, err := os.Lstat(filepath.Join(core.Dir(), sdk.PluginSocket)); !os.IsNotExist(err) {
		t.Fatalf("plugin.sock left behind: %v", err)
	}
}

func TestShutdownIsBoundedWhenAHandlerIgnoresItsContext(t *testing.T) {
	stuck := make(chan struct{})
	entered := make(chan struct{})
	p := basePlugin()
	p.DNS = dnsStub{present: func(context.Context, sdk.DNSChallenge) error {
		close(entered)
		<-stuck // ignores ctx on purpose
		return nil
	}}
	t.Cleanup(func() { close(stuck) })
	core := newCore(t, nil)
	run := core.StartWith(p, sdk.Options{ShutdownTimeout: 300 * time.Millisecond})
	if err := run.WaitReady(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = core.DNSPresent(t.Context(), sdk.DNSChallenge{OperationID: "o", FQDN: "a.example.com.", Value: "v"})
	}()
	<-entered
	start := time.Now()
	if err := run.Stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
}

// --- hello failure paths ---

func TestHelloUnsupportedVersionEndsRun(t *testing.T) {
	core := newCore(t, func(o *sdktest.Options) { o.Speaks = []string{"1.0"} })
	run := core.Start(basePlugin())
	err, exited := run.Exited(5 * time.Second)
	var e *sdk.Error
	if !exited || !errors.As(err, &e) || e.Code != sdk.CodeUnsupportedVersion || !slices.Equal(e.Supported, []string{"1.0"}) {
		t.Fatalf("exited=%v err=%v", exited, err)
	}
	if !strings.Contains(err.Error(), "1.0") {
		t.Errorf("the error should name the supported versions: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(core.Dir(), sdk.PluginSocket)); !os.IsNotExist(err) {
		t.Error("plugin.sock must be removed when Run fails")
	}
}

func TestHelloRefusedAsInvalid(t *testing.T) {
	core := newCore(t, nil)
	p := basePlugin()
	p.Version = "9.9.9" // differs from the manifest
	err, exited := core.Start(p).Exited(5 * time.Second)
	if !exited || !sdk.IsCode(err, sdk.CodeInvalid) {
		t.Fatalf("exited=%v err=%v", exited, err)
	}
}

func TestHelloWithoutCore(t *testing.T) {
	dir := emptyDir(t) // no core.sock
	start := time.Now()
	err := sdk.RunWith(t.Context(), basePlugin(), sdk.Options{Dir: dir, Log: &strings.Builder{}})
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

func TestHelloTimeout(t *testing.T) {
	core := newCore(t, nil)
	core.Stall("/hello", true)
	start := time.Now()
	run := core.StartWith(basePlugin(), sdk.Options{HelloTimeout: 300 * time.Millisecond})
	err, exited := run.Exited(5 * time.Second)
	if !exited || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 4*time.Second {
		t.Fatalf("exited=%v err=%v", exited, err)
	}
}

func TestHelloAnswerWithAnUnspokenProtocol(t *testing.T) {
	dir := emptyDir(t)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"protocol":"9.9","capabilities":[],"config":{},"config_version":1,"server":{}}`))
	})}
	ln := listenUnix(t, filepath.Join(dir, sdk.CoreSocket))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	err := sdk.RunWith(t.Context(), basePlugin(), sdk.Options{Dir: dir, Log: &strings.Builder{}})
	if err == nil || !strings.Contains(err.Error(), "9.9") {
		t.Fatalf("err=%v", err)
	}
}

func TestFirstConfigurationRejectedEndsRun(t *testing.T) {
	p := basePlugin()
	p.ConfigChanged = func(context.Context, sdk.Config, int) error {
		return errors.New("bad value secret-value-123")
	}
	core := newCore(t, nil)
	run := core.Start(p)
	err, exited := run.Exited(5 * time.Second)
	if !exited || err == nil || strings.Contains(err.Error(), "secret-value-123") {
		t.Fatalf("exited=%v err=%v", exited, err)
	}
	if s, ok := core.Status(); !ok || s.State != sdk.StateFailing || strings.Contains(s.Message, "secret-value-123") {
		t.Fatalf("status: %+v", s)
	}
}

func TestRunRefusesAnInvalidPlugin(t *testing.T) {
	dir := emptyDir(t)
	cases := map[string]sdk.Plugin{
		"bad name":                     {Name: "Bad_Name", Version: "1.0.0"},
		"short name":                   {Name: "x", Version: "1.0.0"},
		"no version":                   {Name: "ok-name"},
		"not semver":                   {Name: "ok-name", Version: "1.0"},
		"leading zero":                 {Name: "ok-name", Version: "01.0.0"},
		"reserved word":                {Name: "deploy", Version: "1.0.0"},
		"reserved word kept for later": {Name: "backup", Version: "1.0.0"},
		"dns not listed": {Name: "ok-name", Version: "1.0.0", ExtensionPoints: []string{"certificates"},
			Certificates: certStub(nil), DNS: dnsStub{}},
		"certificates not listed": {Name: "ok-name", Version: "1.0.0", ExtensionPoints: []string{"dns"},
			DNS: dnsStub{}, Certificates: certStub(nil)},
		"dns listed without handler":          {Name: "ok-name", Version: "1.0.0", ExtensionPoints: []string{"dns"}},
		"certificates listed without handler": {Name: "ok-name", Version: "1.0.0", ExtensionPoints: []string{"certificates"}},
		"unknown extension point":             {Name: "ok-name", Version: "1.0.0", ExtensionPoints: []string{"magic"}},
	}
	for name, p := range cases {
		if err := sdk.RunWith(t.Context(), p, sdk.Options{Dir: dir}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("an invalid plugin must not touch the directory: %v", entries)
	}
}

func TestRunNeedsPluginDir(t *testing.T) {
	t.Setenv(sdk.EnvPluginDir, "")
	if err := sdk.Run(t.Context(), basePlugin()); err == nil || !strings.Contains(err.Error(), sdk.EnvPluginDir) {
		t.Fatalf("err=%v", err)
	}
}

func TestRunReadsPluginDirFromEnvironment(t *testing.T) {
	core := newCore(t, nil)
	t.Setenv(sdk.EnvPluginDir, core.Dir())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sdk.RunWith(ctx, basePlugin(), sdk.Options{Log: io.Discard}) }() // Dir comes from the environment
	if err := core.WaitHello(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "plugin.sock", func() bool { return core.Health(ctx) == nil })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDefaultDefaults(t *testing.T) {
	p := sdk.Plugin{Name: "ok-name", Version: "1.2.3-rc.1+build.5", DNS: dnsStub{}}
	core := sdktest.NewCore(t, sdktest.Options{Manifest: sdktest.Manifest{
		Name: "ok-name", Version: "1.2.3-rc.1+build.5", ExtensionPoints: []string{"dns"}, Capabilities: []string{"dns"},
	}})
	core.StartReady(p)
	h := core.Hellos()[0]
	if !slices.Equal(h.Protocols, []string{"0.1"}) || !slices.Equal(h.ExtensionPoints, []string{"dns"}) {
		t.Fatalf("hello: %+v", h)
	}
}
