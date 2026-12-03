package sdktest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// ProviderRecord is a record at the (fake) provider behind a dns plugin.
type ProviderRecord struct {
	Name  string
	Type  string
	Value string
	// Managed is true when the record carries the plugin's "owned by Podos"
	// mark (a comment or tag at a real provider).
	Managed bool
}

// DNSFixture gives the suite a view of the fake provider behind the plugin's
// dns hooks. The provider must be a fake (in memory): the suite writes to it.
type DNSFixture struct {
	// Zone is a zone of the fake account, for example "example.com.".
	Zone string
	// Records lists everything the provider holds now.
	Records func() []ProviderRecord
	// Seed adds a record that is not marked as owned by Podos.
	Seed func(ProviderRecord)
}

// CertificatesFixture tells the suite what the certificates hook issues.
type CertificatesFixture struct {
	// Host is a host the plugin signs for. Default: app.example.com.
	Host string
	// Refused is a host the plugin must answer with not_applicable (a name in
	// no zone of the account). Default: app.no-such-zone.invalid.
	Refused string
}

// Instance is one fresh plugin together with its fixtures. Target.New returns
// a new one for every test so that tests do not see each other's records.
type Instance struct {
	Plugin       sdk.Plugin
	DNS          *DNSFixture          // required when Plugin.DNS is set
	Certificates *CertificatesFixture // optional
	// Hang makes every call the plugin makes to its provider block until the
	// call's context is done, and returns a function that undoes it (and
	// releases anything still blocked). Needed for the "a closed connection
	// stops the work" rule; without it that rule is skipped.
	Hang func() (restore func())
	// Fail makes every call the plugin makes to its provider fail with err,
	// as a real provider could (with a message that echoes the credential
	// it was sent). The suite uses it to run the error paths and look for
	// secrets in what the plugin says about them. Without it those paths
	// are not run.
	Fail func(err error) (restore func())
}

// Target describes the plugin under test.
type Target struct {
	Manifest Manifest
	// Config is the configuration the fake core hands out. Secret fields of
	// the manifest without a value get a made-up one. Use recognisable
	// secret values of at least 4 characters: shorter ones are not removed
	// from messages by the SDK, so a leak of one cannot be told from text.
	Config map[string]any
	// Granted are the capabilities granted; nil: all the manifest asks for.
	Granted []string
	// New returns a fresh plugin (and fixtures) for each test.
	New func() Instance
	// Run starts the plugin. Default: sdk.RunWith. Set it when the plugin
	// wraps or replaces the SDK runtime.
	Run func(context.Context, sdk.Plugin, sdk.Options) error
}

// RunConformance runs the conformance suite of protocol section 12 against
// the plugin, for each extension point it implements. It uses the plugin in
// this process; it does not start a binary. The check "no_secret_in_log_or_errors"
// temporarily points os.Stdout and os.Stderr at a pipe, so do not run it
// in parallel with other tests that print.
func RunConformance(t *testing.T, tg Target) {
	t.Helper()
	tg.suite(t, func(t testing.TB, name string, f func(testing.TB)) {
		t.(*testing.T).Run(name, func(t *testing.T) { f(t) })
	})
}

// Failure is a violation found by CheckConformance.
type Failure struct {
	Check   string // path of the check, for example "dns/present_keeps_second_value_and_repeats"
	Message string
}

// CheckConformance runs the same checks as RunConformance but reports the
// violations instead of failing t. It exists to test the suite itself (a
// deliberately broken plugin must produce failures). only limits the run to
// checks whose path starts with one of the prefixes (or is a parent of
// one). Skipped checks produce no failure. Every check stops its fake core
// and plugin before it returns.
func CheckConformance(t testing.TB, tg Target, only ...string) []Failure {
	t.Helper()
	var (
		mu       sync.Mutex
		failures []Failure
	)
	selected := func(path string) bool {
		if len(only) == 0 {
			return true
		}
		for _, o := range only {
			if strings.HasPrefix(o, path) || strings.HasPrefix(path, o) {
				return true
			}
		}
		return false
	}
	run := func(parent testing.TB, name string, f func(testing.TB)) {
		path := name
		if r, ok := parent.(*recorder); ok {
			path = r.path + "/" + name
		}
		if !selected(path) {
			return
		}
		rec := &recorder{TB: t, path: path}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer rec.runCleanups()
			f(rec) // Fatal and Skip end this goroutine with runtime.Goexit
		}()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for _, m := range rec.messages() {
			failures = append(failures, Failure{Check: path, Message: m})
		}
	}
	tg.suite(t, run)
	return failures
}

// runner runs one named check, as a subtest or recorded.
type runner func(parent testing.TB, name string, f func(testing.TB))

func (tg Target) suite(t testing.TB, run runner) {
	if tg.New == nil || tg.Manifest.Name == "" {
		t.Fatal("sdktest: Target needs Manifest and New")
	}
	probe := tg.New().Plugin
	hasDNS, hasCerts := probe.DNS != nil, probe.Certificates != nil

	run(t, "hello", func(t testing.TB) { tg.testHello(t) })
	run(t, "unsupported_version_exits", func(t testing.TB) { tg.testUnsupportedVersion(t) })
	run(t, "hello_failure_ends_run", func(t testing.TB) { tg.testHelloFailure(t) })
	run(t, "general_hooks_repeat", func(t testing.TB) { tg.testGeneral(t) })
	run(t, "unimplemented_hooks_not_found", func(t testing.TB) { tg.testNotFound(t, hasDNS, hasCerts) })
	if hasDNS {
		run(t, "dns", func(t testing.TB) { tg.testDNS(t, run) })
	}
	if hasCerts {
		run(t, "certificates", func(t testing.TB) { tg.testCertificates(t, run) })
	}
	if len(tg.Manifest.Actions) > 0 {
		run(t, "actions_end_with_done_or_error", func(t testing.TB) { tg.testActions(t) })
	}
	run(t, "closed_connection_stops_work", func(t testing.TB) { tg.testClosedConnection(t, run, hasDNS, hasCerts) })
	run(t, "no_secret_in_log_or_errors", func(t testing.TB) { tg.testSecrets(t, hasDNS, hasCerts) })
}

// recorder is a testing.TB that records failures instead of failing the real
// test. Fatal and Skip stop the calling goroutine. It runs its own cleanups
// when its check ends.
type recorder struct {
	testing.TB // the real test, for TempDir and the like
	path       string
	mu         sync.Mutex
	msgs       []string
	cleanups   []func()
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, s)
}

func (r *recorder) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.msgs...)
}

func (r *recorder) Cleanup(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanups = append(r.cleanups, f)
}

func (r *recorder) runCleanups() {
	for {
		r.mu.Lock()
		n := len(r.cleanups)
		if n == 0 {
			r.mu.Unlock()
			return
		}
		f := r.cleanups[n-1]
		r.cleanups = r.cleanups[:n-1]
		r.mu.Unlock()
		f()
	}
}

func (r *recorder) Helper()                   {}
func (r *recorder) Log(...any)                {}
func (r *recorder) Logf(string, ...any)       {}
func (r *recorder) Error(a ...any)            { r.add(fmt.Sprint(a...)) }
func (r *recorder) Errorf(f string, a ...any) { r.add(fmt.Sprintf(f, a...)) }
func (r *recorder) Fail()                     { r.add("failed") }
func (r *recorder) Failed() bool              { return len(r.messages()) > 0 }
func (r *recorder) FailNow()                  { r.add("failed"); runtime.Goexit() }
func (r *recorder) Fatal(a ...any)            { r.add(fmt.Sprint(a...)); runtime.Goexit() }
func (r *recorder) Fatalf(f string, a ...any) { r.add(fmt.Sprintf(f, a...)); runtime.Goexit() }
func (r *recorder) Skip(...any)               { runtime.Goexit() }
func (r *recorder) Skipf(string, ...any)      { runtime.Goexit() }
func (r *recorder) SkipNow()                  { runtime.Goexit() }

// --- environment ---

type env struct {
	core    *Core
	run     *Running
	inst    Instance
	secrets []string
}

func (tg Target) config() (map[string]any, []string) {
	cfg := map[string]any{}
	for k, v := range tg.Config {
		cfg[k] = v
	}
	var secrets []string
	for _, f := range tg.Manifest.Config {
		if f.Type != "secret" {
			continue
		}
		if _, ok := cfg[f.Name]; !ok {
			cfg[f.Name] = "sdktest-secret-" + f.Name + "-0f3a9c"
		}
		if s, ok := cfg[f.Name].(string); ok && s != "" {
			secrets = append(secrets, s)
		}
	}
	return cfg, secrets
}

func (tg Target) coreOptions() (Options, []string) {
	cfg, secrets := tg.config()
	return Options{Manifest: tg.Manifest, Granted: tg.Granted, Config: cfg}, secrets
}

func (tg Target) newCore(t testing.TB, mod func(*Options)) (*Core, []string) {
	t.Helper()
	opts, secrets := tg.coreOptions()
	if mod != nil {
		mod(&opts)
	}
	core := NewCore(t, opts)
	if tg.Run != nil {
		core.UseRunner(tg.Run)
	}
	return core, secrets
}

// newEnv starts a fresh fake core and plugin. wrap may replace the plugin.
func (tg Target) newEnv(t testing.TB, wrap func(*Instance)) *env {
	t.Helper()
	core, secrets := tg.newCore(t, nil)
	inst := tg.New()
	if wrap != nil {
		wrap(&inst)
	}
	if inst.Plugin.DNS != nil && inst.DNS == nil {
		t.Fatal("sdktest: the plugin implements DNS: Instance.DNS (the fixture) is required")
	}
	run := core.StartReady(inst.Plugin)
	return &env{core: core, run: run, inst: inst, secrets: secrets}
}

func testCtx(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func expectCode(t testing.TB, what string, err error, code sdk.Code) {
	t.Helper()
	if !sdk.IsCode(err, code) {
		t.Errorf("%s: want error code %q, got %v", what, code, err)
	}
}

// --- hello and general rules ---

func (tg Target) testHello(t testing.TB) {
	e := tg.newEnv(t, nil)
	hellos := e.core.Hellos()
	if len(hellos) == 0 {
		t.Fatal("no hello received")
	}
	if n := e.core.HelloCalls(); n != 1 {
		t.Errorf("hello was called %d times; a plugin calls it once (section 4)", n)
	}
	h := hellos[0]
	if h.Name != tg.Manifest.Name || h.Version != tg.Manifest.Version {
		t.Errorf("hello name/version %q/%q differ from the manifest", h.Name, h.Version)
	}
	if !slices.Contains(h.Protocols, sdk.ProtocolVersion) {
		t.Errorf("hello protocols %v do not include %s", h.Protocols, sdk.ProtocolVersion)
	}
	for _, c := range []struct {
		on bool
		ep string
	}{{e.inst.Plugin.DNS != nil, sdk.ExtDNS}, {e.inst.Plugin.Certificates != nil, sdk.ExtCertificates}} {
		if c.on && !slices.Contains(h.ExtensionPoints, c.ep) {
			t.Errorf("hello extension_points %v lack %q although the plugin implements it", h.ExtensionPoints, c.ep)
		}
	}
	if err := e.core.Health(testCtx(t)); err != nil {
		t.Errorf("health after hello: %v", err)
	}
	if n := e.core.HelloCalls(); n != 1 {
		t.Errorf("hello was called %d times by the time the plugin served a hook", n)
	}
}

// exitTimeout is how long the suite waits for a plugin that must end.
const exitTimeout = 3 * time.Second

func (tg Target) testUnsupportedVersion(t testing.TB) {
	core, _ := tg.newCore(t, func(o *Options) { o.Speaks = []string{"9.9"} })
	run := core.Start(tg.New().Plugin)
	err, exited := run.Exited(exitTimeout)
	if !exited {
		t.Fatal("the plugin kept running after unsupported_version; it must exit with a non-zero status")
	}
	var se *sdk.Error
	if err == nil || !errors.As(err, &se) || se.Code != sdk.CodeUnsupportedVersion {
		t.Errorf("want a non-nil error wrapping unsupported_version, got %v", err)
	}
}

func (tg Target) testHelloFailure(t testing.TB) {
	core, _ := tg.newCore(t, func(o *Options) {
		o.HelloError = &sdk.Error{Code: sdk.CodeUnavailable, Message: "the core is starting", RetryAfterSeconds: 1}
	})
	run := core.Start(tg.New().Plugin)
	err, exited := run.Exited(exitTimeout)
	if !exited {
		t.Fatal("the plugin kept running after a failed hello; it must exit with a non-zero status (section 4)")
	}
	if err == nil {
		t.Error("the plugin ended with success after a failed hello; it must exit with a non-zero status")
	}
}

func (tg Target) testGeneral(t testing.TB) {
	e := tg.newEnv(t, nil)
	ctx := testCtx(t)
	for i := 0; i < 2; i++ {
		if err := e.core.Health(ctx); err != nil {
			t.Errorf("health #%d: %v", i, err)
		}
		if err := e.core.Tick(ctx); err != nil {
			t.Errorf("tick #%d: %v", i, err)
		}
		if err := e.core.ConfigChanged(ctx, e.core.Options().Config, 1); err != nil {
			t.Errorf("config-changed #%d with the same version: %v", i, err)
		}
	}
	resp, err := e.core.Raw(ctx, "POST", sdk.HookPrefix+"/tick", nil, []byte(`{"unknown_field": {"a": [1, 2]}}`))
	if err != nil || resp.Status != http.StatusOK {
		t.Errorf("a body with unknown fields must be accepted: %v %v", resp, err)
	}
}

func (tg Target) testNotFound(t testing.TB, hasDNS, hasCerts bool) {
	if hasDNS && hasCerts {
		t.Skip("the plugin implements every hooked extension point")
	}
	e := tg.newEnv(t, nil)
	ctx := testCtx(t)
	ch := challenge("x.example.com", "nf")
	if !hasDNS {
		expectCode(t, "dns/present", e.core.DNSPresent(ctx, ch), sdk.CodeNotFound)
		expectCode(t, "dns/cleanup", e.core.DNSCleanup(ctx, ch), sdk.CodeNotFound)
	}
	if !hasCerts {
		csr, err := newCSR("a.example.com")
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.core.Sign(ctx, sdk.SignRequest{Host: "a.example.com", CSRPEM: csr})
		expectCode(t, "certificates/sign", err, sdk.CodeNotFound)
	}
}

// --- actions ---

func (tg Target) testActions(t testing.TB) {
	e := tg.newEnv(t, nil)
	ctx := testCtx(t)
	for _, name := range tg.Manifest.Actions {
		lines, err := e.core.Action(ctx, name, nil)
		var se *sdk.Error
		switch {
		case err == nil:
		case errors.As(err, &se) && se.Code == sdk.CodeNotFound:
			t.Errorf("action %q is in the manifest but the plugin does not implement it", name)
		case errors.As(err, &se):
			// ended with an error line: allowed
		default:
			t.Errorf("action %q: the stream must end with done or an error line: %v", name, err)
		}
		for _, l := range lines {
			for _, s := range e.secrets {
				if strings.Contains(l, s) {
					t.Errorf("action %q printed a configuration secret: %q", name, l)
				}
			}
		}
	}
}

// --- closed connection ---

// spy wraps the plugin's providers to see when a call starts and ends.
type spy struct {
	dns      sdk.DNSProvider
	certs    sdk.CertificateProvider
	entered  chan struct{}
	returned chan struct{}
}

func newSpy() *spy {
	return &spy{entered: make(chan struct{}, 1), returned: make(chan struct{}, 1)}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (s *spy) Present(ctx context.Context, c sdk.DNSChallenge) error {
	signal(s.entered)
	defer signal(s.returned)
	return s.dns.Present(ctx, c)
}

func (s *spy) Cleanup(ctx context.Context, c sdk.DNSChallenge) error {
	signal(s.entered)
	defer signal(s.returned)
	return s.dns.Cleanup(ctx, c)
}

func (s *spy) Sign(ctx context.Context, r sdk.SignRequest) (sdk.SignResponse, error) {
	signal(s.entered)
	defer signal(s.returned)
	return s.certs.Sign(ctx, r)
}

func (tg Target) testClosedConnection(t testing.TB, run runner, hasDNS, hasCerts bool) {
	if !hasDNS && !hasCerts {
		t.Skip("the plugin implements no hook that does provider work")
	}
	if tg.New().Hang == nil {
		t.Skip("Instance.Hang is not set: cannot make the provider block, so this rule is not tested")
	}
	type hookCall struct {
		name string
		on   bool
		call func(ctx context.Context, e *env) error
	}
	calls := []hookCall{
		{"dns/present", hasDNS, func(ctx context.Context, e *env) error {
			return e.core.DNSPresent(ctx, challenge(zoneHost(e.inst.DNS.Zone, "hang"), "h-1"))
		}},
		{"dns/cleanup", hasDNS, func(ctx context.Context, e *env) error {
			return e.core.DNSCleanup(ctx, challenge(zoneHost(e.inst.DNS.Zone, "hang"), "h-2"))
		}},
		{"certificates/sign", hasCerts, func(ctx context.Context, e *env) error {
			host := tg.certHost(e.inst)
			csr, err := newCSR(host)
			if err != nil {
				return err
			}
			_, err = e.core.Sign(ctx, sdk.SignRequest{Host: host, CSRPEM: csr})
			return err
		}},
	}
	for _, hc := range calls {
		if !hc.on {
			continue
		}
		run(t, strings.ReplaceAll(hc.name, "/", "_"), func(t testing.TB) {
			s := newSpy()
			e := tg.newEnv(t, func(inst *Instance) {
				s.dns, s.certs = inst.Plugin.DNS, inst.Plugin.Certificates
				if s.dns != nil {
					inst.Plugin.DNS = s
				}
				if s.certs != nil {
					inst.Plugin.Certificates = s
				}
			})
			restore := e.inst.Hang()
			defer restore()
			ctx, cancel := context.WithCancel(testCtx(t))
			var wg sync.WaitGroup
			wg.Add(1)
			go func() { defer wg.Done(); _ = hc.call(ctx, e) }()
			select {
			case <-s.entered:
			case <-time.After(5 * time.Second):
				cancel()
				wg.Wait()
				t.Fatal("the hook never reached the plugin's code")
			}
			time.Sleep(50 * time.Millisecond) // let the call block inside the provider
			cancel()                          // closes the connection
			wg.Wait()
			select {
			case <-s.returned:
			case <-time.After(3 * time.Second):
				t.Errorf("%s kept working 3 seconds after the connection closed", hc.name)
			}
		})
	}
}

// --- secrets ---

// captureStd points os.Stdout and os.Stderr at a pipe until the returned
// function is called (or the check ends). A plugin that prints a secret with
// fmt.Println or the log package bypasses the SDK's logger; this is how the
// suite sees it.
func captureStd(t testing.TB) (stop func() string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("sdktest: pipe: %v", err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	buf := &syncBuffer{}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(buf, r); close(done) }()
	var once sync.Once
	var out string
	stop = func() string {
		once.Do(func() {
			os.Stdout, os.Stderr = oldOut, oldErr
			_ = w.Close()
			<-done
			_ = r.Close()
			out = buf.String()
		})
		return out
	}
	t.Cleanup(func() { stop() })
	return stop
}

func (tg Target) testSecrets(t testing.TB, hasDNS, hasCerts bool) {
	_, secrets := tg.config()
	if len(secrets) == 0 {
		t.Skip("the manifest declares no secret configuration field")
	}
	stopStd := captureStd(t)
	e := tg.newEnv(t, nil)
	ctx := testCtx(t)
	var output []string // action output lines

	exercise := func() {
		_ = e.core.Tick(ctx)
		_ = e.core.Health(ctx)
		if hasDNS {
			ch := challenge(zoneHost(e.inst.DNS.Zone, "secret"), "s-1")
			_ = e.core.DNSPresent(ctx, ch)
			_ = e.core.DNSCleanup(ctx, ch)
			_ = e.core.DNSPresent(ctx, challenge("nowhere.invalid", "s-2"))
			if resp, err := e.core.Raw(ctx, "POST", sdk.HookDNSPresent, nil, []byte(`{"host":"s-4"}`)); err == nil && resp.Status >= 400 {
				_ = e.core.recordError(resp)
			}
		}
		if hasCerts {
			host := tg.certHost(e.inst)
			if csr, err := newCSR(host); err == nil {
				_, _ = e.core.Sign(ctx, sdk.SignRequest{Host: host, CSRPEM: csr})
			}
			_, _ = e.core.Sign(ctx, sdk.SignRequest{Host: host, CSRPEM: "garbage"})
			if csr, err := newCSR(tg.certRefused(e.inst)); err == nil {
				_, _ = e.core.Sign(ctx, sdk.SignRequest{Host: tg.certRefused(e.inst), CSRPEM: csr})
			}
		}
		for _, name := range tg.Manifest.Actions {
			lines, _ := e.core.Action(ctx, name, nil)
			output = append(output, lines...)
		}
	}
	exercise()
	if e.inst.Fail != nil {
		// Error paths: a provider error that echoes the credential, as real
		// providers sometimes do.
		restore := e.inst.Fail(fmt.Errorf("the provider rejected the request (credential %s)", strings.Join(secrets, " ")))
		exercise()
		restore()
	}
	// A configuration the plugin may refuse: its refusal must not echo values.
	_ = e.core.ConfigChanged(ctx, map[string]any{}, 2)
	_ = e.core.ConfigChanged(ctx, e.core.Options().Config, 3)

	sources := map[string][]string{
		"the plugin log": {e.run.Log(), stopStd()},
		"action output":  output,
	}
	for _, he := range e.core.HookErrors() {
		sources["a hook error message"] = append(sources["a hook error message"], he.Message)
	}
	for _, s := range e.core.Statuses() {
		sources["a status message"] = append(sources["a status message"], s.Message)
	}
	for where, texts := range sources {
		for _, text := range texts {
			for _, s := range secrets {
				if strings.Contains(text, s) {
					t.Errorf("a configuration secret appears in %s: %.200q", where, text)
				}
			}
		}
	}
}
