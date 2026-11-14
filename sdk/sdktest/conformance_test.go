package sdktest_test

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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// faults are deliberate violations of the conformance rules. Each one must
// make the suite report a failure in the check of its rule; the zero value is
// a correct plugin.
type faults struct {
	presentReplaces     bool   // dns/present drops other values of the name
	presentDuplicates   bool   // dns/present adds the value again on a repeat
	cleanupMissingFails bool   // cleanup of a missing object is an error
	cleanupAll          bool   // cleanup removes every value of the name
	cleanupNoZoneFails  bool   // cleanup of a name in no zone is an error
	noNotApplicable     bool   // a name in no zone is accepted
	convergeOverwrites  bool   // converge takes over an unmarked record
	convergeDiffers     bool   // a repeated converge answers differently
	convergeTouchesTXT  bool   // converge deletes owned TXT records not in the set
	convergeKeepsStale  bool   // converge never deletes owned records
	signFailsOnRepeat   bool   // certificates/sign fails when repeated
	configFailsOnRepeat bool   // config-changed with the same version fails
	ignoreCancelOn      string // this hook keeps working after the connection closed

	// Leaks. The short secret is below the 4 characters the SDK removes.
	shortSecret     bool // the configured secret has 3 characters
	errorLeaks      bool // the not_applicable message holds the secret
	statusLeaks     bool // the status message holds the secret
	actionLeaks     bool // the action prints the secret
	stderrLeaks     bool // present prints the secret on standard error, bypassing the SDK logger
	loggerLeaks     bool // present logs the secret through sdk.Logger (the SDK removes it)
	providerEchoes  bool // the provider's error echoes a credential: the suite injects it, the plugin passes it on
	pluginEchoesErr bool // the plugin copies the provider's error into its own *Error
}

const (
	longSecret  = "tok-abcdef123456"
	shortSecret = "k9!"
)

type memDNS struct {
	f       faults
	mu      sync.Mutex
	zone    string
	recs    []sdktest.ProviderRecord
	token   string
	hang    bool
	release chan struct{}
	failErr error
	signed  map[string]bool
	conv    map[string]int
	ca      *ecdsa.PrivateKey
	caCert  *x509.Certificate
	applied map[int]int
}

func newMem(f faults) *memDNS {
	m := &memDNS{f: f, zone: "example.com.", release: make(chan struct{}), signed: map[string]bool{},
		conv: map[string]int{}, applied: map[int]int{}}
	m.ca, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &m.ca.PublicKey, m.ca)
	m.caCert, _ = x509.ParseCertificate(der)
	return m
}

// enter starts a provider call: it can hang (and ignore the context for the
// hook named in ignoreCancelOn) or fail.
func (m *memDNS) enter(ctx context.Context, hook string) error {
	m.mu.Lock()
	hang, fail := m.hang, m.failErr
	m.mu.Unlock()
	if hang {
		if m.f.ignoreCancelOn == hook {
			<-m.release
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if fail != nil {
		if m.f.pluginEchoesErr {
			return sdk.Errorf(sdk.CodeFailed, "%s", fail.Error())
		}
		return fail
	}
	return ctx.Err()
}

func (m *memDNS) inZone(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	z := strings.TrimSuffix(m.zone, ".")
	return n == z || strings.HasSuffix(n, "."+z)
}

func same(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func filter(in []sdktest.ProviderRecord, keep func(sdktest.ProviderRecord) bool) []sdktest.ProviderRecord {
	var out []sdktest.ProviderRecord
	for _, r := range in {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func (m *memDNS) Present(ctx context.Context, c sdk.DNSChallenge) error {
	if err := m.enter(ctx, "dns/present"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.f.loggerLeaks {
		sdk.Logger(ctx).Info("presenting", "token", m.token)
	}
	if m.f.stderrLeaks {
		fmt.Fprintln(os.Stderr, "presenting with token", m.token)
	}
	if !m.inZone(c.FQDN) && !m.f.noNotApplicable {
		msg := "no zone for " + c.FQDN
		if m.f.errorLeaks {
			msg += " (token " + m.token + ")"
		}
		return sdk.Errorf(sdk.CodeNotApplicable, "%s", msg)
	}
	if m.f.presentReplaces {
		m.recs = filter(m.recs, func(r sdktest.ProviderRecord) bool { return !(same(r.Name, c.FQDN) && r.Type == "TXT") })
	}
	if !m.f.presentDuplicates {
		for _, r := range m.recs {
			if same(r.Name, c.FQDN) && r.Type == "TXT" && r.Value == c.Value {
				return nil
			}
		}
	}
	m.recs = append(m.recs, sdktest.ProviderRecord{Name: c.FQDN, Type: "TXT", Value: c.Value, Managed: true})
	return nil
}

func (m *memDNS) Cleanup(ctx context.Context, c sdk.DNSChallenge) error {
	if err := m.enter(ctx, "dns/cleanup"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.inZone(c.FQDN) && m.f.cleanupNoZoneFails {
		return sdk.Errorf(sdk.CodeNotApplicable, "no zone for %s", c.FQDN)
	}
	had := false
	m.recs = filter(m.recs, func(r sdktest.ProviderRecord) bool {
		hit := same(r.Name, c.FQDN) && r.Type == "TXT" && (m.f.cleanupAll || r.Value == c.Value)
		had = had || hit
		return !hit
	})
	if !had && m.f.cleanupMissingFails {
		return sdk.Errorf(sdk.CodeNotFound, "no such record")
	}
	return nil
}

func (m *memDNS) Converge(ctx context.Context, req sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
	if err := m.enter(ctx, "dns/converge"); err != nil {
		return sdk.ConvergeResponse{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	type nt struct{ n, t string }
	want := map[nt]map[string]bool{}
	var res []sdk.RecordResult
	conflict := map[nt]bool{}
	for _, r := range req.Records {
		k := nt{strings.ToLower(strings.TrimSuffix(r.Name, ".")), r.Type}
		out := sdk.RecordResult{Name: r.Name, Type: r.Type, State: sdk.RecordOK}
		switch {
		case !m.inZone(r.Name):
			out.State = sdk.RecordNotApplicable
		default:
			for i, x := range m.recs {
				if same(x.Name, r.Name) && x.Type == r.Type && !x.Managed {
					if m.f.convergeOverwrites {
						m.recs[i].Value, m.recs[i].Managed = r.Value, true
					} else {
						conflict[k] = true
						out.State, out.Message = sdk.RecordConflict, "record exists and is not managed by Podos"
					}
				}
			}
			if !conflict[k] {
				if want[k] == nil {
					want[k] = map[string]bool{}
				}
				want[k][r.Value] = true
			}
		}
		res = append(res, out)
	}
	m.conv[req.OperationID]++
	if m.f.convergeDiffers && m.conv[req.OperationID] > 1 && len(res) > 0 {
		res[0].Message = "this is a repeat"
	}
	m.recs = filter(m.recs, func(x sdktest.ProviderRecord) bool {
		k := nt{strings.ToLower(strings.TrimSuffix(x.Name, ".")), x.Type}
		if m.f.convergeKeepsStale {
			return true
		}
		txtSafe := x.Type == "TXT" && !m.f.convergeTouchesTXT
		return !x.Managed || txtSafe || want[k][x.Value]
	})
	for k, vals := range want {
		for v := range vals {
			found := false
			for _, x := range m.recs {
				if strings.EqualFold(strings.TrimSuffix(x.Name, "."), k.n) && x.Type == k.t && x.Value == v {
					found = true
				}
			}
			if !found {
				m.recs = append(m.recs, sdktest.ProviderRecord{Name: k.n + ".", Type: k.t, Value: v, Managed: true})
			}
		}
	}
	return sdk.ConvergeResponse{Records: res}, nil
}

func (m *memDNS) Sign(ctx context.Context, req sdk.SignRequest) (sdk.SignResponse, error) {
	if err := m.enter(ctx, "certificates/sign"); err != nil {
		return sdk.SignResponse{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.f.signFailsOnRepeat && m.signed[req.OperationID] {
		return sdk.SignResponse{}, sdk.Errorf(sdk.CodeConflict, "operation already used")
	}
	blk, _ := pem.Decode([]byte(req.CSRPEM))
	if blk == nil {
		return sdk.SignResponse{}, sdk.Errorf(sdk.CodeInvalid, "csr_pem is not a PEM request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return sdk.SignResponse{}, sdk.Errorf(sdk.CodeInvalid, "csr_pem is not a certificate request")
	}
	notAfter := time.Now().Add(24 * time.Hour).UTC()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: csr.Subject, DNSNames: req.Domains,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, m.caCert, csr.PublicKey, m.ca)
	if err != nil {
		return sdk.SignResponse{}, sdk.Errorf(sdk.CodeFailed, "cannot sign")
	}
	m.signed[req.OperationID] = true
	return sdk.SignResponse{ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), NotAfter: notAfter}, nil
}

func (m *memDNS) configure(_ context.Context, cfg sdk.Config, version int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applied[version]++
	if m.f.configFailsOnRepeat && m.applied[version] > 1 {
		return sdk.Errorf(sdk.CodeConflict, "version %d already applied", version)
	}
	if t := cfg.Text("api_token"); t != "" {
		m.token = t
	}
	return nil
}

func (m *memDNS) tick(ctx context.Context) error {
	if m.f.statusLeaks {
		m.mu.Lock()
		msg := "token is " + m.token
		m.mu.Unlock()
		return sdk.ClientFrom(ctx).SetStatus(ctx, sdk.StateOK, msg)
	}
	return nil
}

func (m *memDNS) say(_ context.Context, _ sdk.Args, out sdk.LineWriter) error {
	if m.f.actionLeaks {
		m.mu.Lock()
		defer m.mu.Unlock()
		return out.Line("the token is " + m.token)
	}
	return out.Line("hello")
}

var manifest = sdktest.Manifest{
	Name: "mem-dns", Version: "0.1.0", Protocols: []string{sdk.ProtocolVersion},
	ExtensionPoints: []string{sdk.ExtDNS, sdk.ExtCertificates},
	Capabilities:    []string{sdk.CapDNS, sdk.CapCertificates},
	Config:          []sdktest.ConfigField{{Name: "api_token", Type: "secret"}},
	Actions:         []string{"say"},
}

func target(f faults) sdktest.Target {
	secret := longSecret
	if f.shortSecret {
		secret = shortSecret
	}
	return sdktest.Target{
		Manifest: manifest,
		Config:   map[string]any{"api_token": secret},
		New: func() sdktest.Instance {
			m := newMem(f)
			return sdktest.Instance{
				Plugin: sdk.Plugin{
					Name: manifest.Name, Version: manifest.Version,
					DNS: m, Certificates: m, ConfigChanged: m.configure, Tick: m.tick,
					Actions: map[string]sdk.Action{"say": m.say},
				},
				DNS: &sdktest.DNSFixture{
					Zone: m.zone,
					Records: func() []sdktest.ProviderRecord {
						m.mu.Lock()
						defer m.mu.Unlock()
						return append([]sdktest.ProviderRecord(nil), m.recs...)
					},
					Seed: func(r sdktest.ProviderRecord) {
						m.mu.Lock()
						defer m.mu.Unlock()
						r.Managed = false
						m.recs = append(m.recs, r)
					},
				},
				Hang: func() func() {
					m.mu.Lock()
					m.hang = true
					m.mu.Unlock()
					return func() {
						m.mu.Lock()
						m.hang = false
						m.mu.Unlock()
						select {
						case <-m.release:
						default:
							close(m.release)
						}
					}
				},
				Fail: func(err error) func() {
					m.mu.Lock()
					m.failErr = err
					m.mu.Unlock()
					return func() {
						m.mu.Lock()
						m.failErr = nil
						m.mu.Unlock()
					}
				},
			}
		},
	}
}

// failedChecks returns the sorted, distinct check paths of the failures.
func failedChecks(fs []sdktest.Failure) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		if !seen[f.Check] {
			seen[f.Check] = true
			out = append(out, f.Check)
		}
	}
	sort.Strings(out)
	return out
}

// The suite passes a correct plugin, both as subtests and recorded.
func TestConformanceAcceptsCorrectPlugin(t *testing.T) {
	sdktest.RunConformance(t, target(faults{}))
	if f := sdktest.CheckConformance(t, target(faults{})); len(f) != 0 {
		t.Fatalf("a correct plugin has failures: %+v", f)
	}
}

// Every deliberately broken plugin must make the suite fail in exactly the
// check that belongs to the rule it breaks (and in no other of the checks run).
func TestConformanceCatchesViolations(t *testing.T) {
	hooks := []string{"dns/present", "dns/cleanup", "dns/converge", "certificates/sign"}
	type tc struct {
		name string
		f    faults
		only []string // checks run
		want []string // checks that must fail, and only these
	}
	cases := []tc{
		{"present replaces the other value", faults{presentReplaces: true}, []string{"dns/present_keeps"}, []string{"dns/present_keeps_second_value_and_repeats"}},
		{"present duplicates on repeat", faults{presentDuplicates: true}, []string{"dns/present_keeps"}, []string{"dns/present_keeps_second_value_and_repeats"}},
		{"cleanup of a missing record fails", faults{cleanupMissingFails: true}, []string{"dns/cleanup_removes"}, []string{"dns/cleanup_removes_exactly_this_value_and_missing_succeeds"}},
		{"cleanup removes every value", faults{cleanupAll: true}, []string{"dns/cleanup_removes"}, []string{"dns/cleanup_removes_exactly_this_value_and_missing_succeeds"}},
		{"cleanup in no zone fails", faults{cleanupNoZoneFails: true}, []string{"dns/cleanup_in_no_zone"}, []string{"dns/cleanup_in_no_zone_succeeds"}},
		{"a name in no zone is accepted", faults{noNotApplicable: true}, []string{"dns/name_in_no_zone"}, []string{"dns/name_in_no_zone_is_not_applicable"}},
		{"converge takes over an unmarked record", faults{convergeOverwrites: true}, []string{"dns/converge"}, []string{"dns/converge_marks_and_leaves_unmarked_alone"}},
		{"a repeated converge answers differently", faults{convergeDiffers: true}, []string{"dns/converge"}, []string{"dns/converge_repeats_same_result"}},
		{"converge deletes owned TXT records", faults{convergeTouchesTXT: true}, []string{"dns/converge"}, []string{"dns/converge_leaves_txt_alone"}},
		{"converge never deletes owned records", faults{convergeKeepsStale: true}, []string{"dns/converge"}, []string{"dns/converge_deletes_owned_not_in_set"}},
		{"sign fails on repeat", faults{signFailsOnRepeat: true}, []string{"certificates"}, []string{"certificates/sign_and_repeat"}},
		{"config-changed fails on repeat", faults{configFailsOnRepeat: true}, []string{"general_hooks_repeat"}, []string{"general_hooks_repeat"}},
		{"the secret is on standard error", faults{stderrLeaks: true}, []string{"no_secret"}, []string{"no_secret_in_log_or_errors"}},
		{"a short secret is in an error message", faults{shortSecret: true, errorLeaks: true}, []string{"no_secret"}, []string{"no_secret_in_log_or_errors"}},
		{"a short secret is in a status", faults{shortSecret: true, statusLeaks: true}, []string{"no_secret"}, []string{"no_secret_in_log_or_errors"}},
		{"a short secret is in action output", faults{shortSecret: true, actionLeaks: true}, []string{"no_secret", "actions_end"}, []string{"actions_end_with_done_or_error", "no_secret_in_log_or_errors"}},
		{"a provider error that echoes a short credential is passed on", faults{shortSecret: true}, []string{"no_secret"}, []string{"no_secret_in_log_or_errors"}},
	}
	for _, h := range hooks {
		cases = append(cases, tc{"work continues after the connection closed: " + h, faults{ignoreCancelOn: h},
			[]string{"closed_connection_stops_work"}, []string{"closed_connection_stops_work/" + strings.ReplaceAll(h, "/", "_")}})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			failures := sdktest.CheckConformance(t, target(c.f), c.only...)
			if got := failedChecks(failures); !slices.Equal(got, c.want) {
				t.Errorf("failing checks %v, want %v\n%+v", got, c.want, failures)
			}
		})
	}
}

// The SDK removes a long secret from its channels, so these plugins that
// leak through an SDK channel do not fail the suite: the safety net works.
func TestConformanceAcceptsLeaksTheSDKRemoves(t *testing.T) {
	for name, f := range map[string]faults{
		"log through sdk.Logger":                 {loggerLeaks: true},
		"error message":                          {errorLeaks: true},
		"status message":                         {statusLeaks: true},
		"action output":                          {actionLeaks: true},
		"a provider error that echoes the token": {pluginEchoesErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := sdktest.CheckConformance(t, target(f), "no_secret", "actions_end"); len(got) != 0 {
				t.Errorf("failures: %+v", got)
			}
		})
	}
}

// --- the runtime rules, with runtimes that break them ---

func postHello(dir string) error {
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", filepath.Join(dir, sdk.CoreSocket))
	}}}
	body, _ := json.Marshal(sdk.HelloRequest{Name: manifest.Name, Version: manifest.Version,
		Protocols: []string{sdk.ProtocolVersion}, ExtensionPoints: []string{}})
	resp, err := hc.Post("http://core/plugin/v0/hello", "application/json", bytes.NewReader(body))
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestConformanceCatchesRuntimeViolations(t *testing.T) {
	cases := []struct {
		name string
		run  func(context.Context, sdk.Plugin, sdk.Options) error
		only []string
		want []string
	}{
		{"keeps running after unsupported_version",
			func(ctx context.Context, p sdk.Plugin, o sdk.Options) error {
				err := sdk.RunWith(ctx, p, o)
				if sdk.IsCode(err, sdk.CodeUnsupportedVersion) {
					<-ctx.Done()
					return nil
				}
				return err
			}, []string{"unsupported_version_exits"}, []string{"unsupported_version_exits"}},
		{"ends with success after unsupported_version",
			func(ctx context.Context, p sdk.Plugin, o sdk.Options) error {
				if err := sdk.RunWith(ctx, p, o); sdk.IsCode(err, sdk.CodeUnsupportedVersion) {
					return nil
				} else {
					return err
				}
			}, []string{"unsupported_version_exits"}, []string{"unsupported_version_exits"}},
		{"calls hello twice",
			func(ctx context.Context, p sdk.Plugin, o sdk.Options) error {
				_ = postHello(o.Dir) // one more hello than the protocol allows
				return sdk.RunWith(ctx, p, o)
			}, []string{"hello"}, []string{"hello"}},
		{"ends with success after a failed hello",
			func(ctx context.Context, p sdk.Plugin, o sdk.Options) error {
				if err := sdk.RunWith(ctx, p, o); err != nil && !sdk.IsCode(err, sdk.CodeUnsupportedVersion) {
					return nil
				} else {
					return err
				}
			}, []string{"hello_failure_ends_run"}, []string{"hello_failure_ends_run"}},
		{"keeps running after a failed hello",
			func(ctx context.Context, p sdk.Plugin, o sdk.Options) error {
				if err := sdk.RunWith(ctx, p, o); err != nil && !sdk.IsCode(err, sdk.CodeUnsupportedVersion) {
					<-ctx.Done()
					return nil
				} else {
					return err
				}
			}, []string{"hello_failure_ends_run"}, []string{"hello_failure_ends_run"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tg := target(faults{})
			tg.Run = c.run
			if got := failedChecks(sdktest.CheckConformance(t, tg, c.only...)); !slices.Equal(got, c.want) {
				t.Errorf("failing checks %v, want %v", got, c.want)
			}
		})
	}
	// A runner that is correct passes the same checks.
	tg := target(faults{})
	tg.Run = sdk.RunWith
	if got := sdktest.CheckConformance(t, tg, "hello", "unsupported_version_exits", "hello_failure_ends_run"); len(got) != 0 {
		t.Errorf("failures: %+v", got)
	}
}

// A plugin without certificates is checked for the not_found answer.
func TestConformanceUnimplementedPointsAnswerNotFound(t *testing.T) {
	tg := target(faults{})
	inner := tg.New
	tg.Manifest.ExtensionPoints = []string{sdk.ExtDNS}
	tg.New = func() sdktest.Instance {
		i := inner()
		i.Plugin.Certificates = nil
		return i
	}
	if f := sdktest.CheckConformance(t, tg); len(f) != 0 {
		t.Fatalf("failures: %+v", f)
	}
}

// CheckConformance stops what it starts: no plugin socket is left behind.
func TestCheckConformanceCleansUp(t *testing.T) {
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "pp*"))
	_ = sdktest.CheckConformance(t, target(faults{}), "hello", "general_hooks_repeat")
	after, _ := filepath.Glob(filepath.Join(os.TempDir(), "pp*"))
	if len(after) > len(before) {
		t.Fatalf("temporary directories left behind: %v", after)
	}
}
