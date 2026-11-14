package sdk_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

var allPoints = []string{sdk.ExtDNS, sdk.ExtCertificates, sdk.ExtIngressPolicy, sdk.ExtFirewallSources}
var allCaps = []string{sdk.CapDNS, sdk.CapCertificates, sdk.CapIngressPolicy, sdk.CapFirewallSources, sdk.CapDomainsRead}

var testManifest = sdktest.Manifest{
	Name: "t-plugin", Version: "0.1.0", Protocols: []string{sdk.ProtocolVersion},
	ExtensionPoints: allPoints, Capabilities: allCaps,
	Config: []sdktest.ConfigField{{Name: "api_token", Type: "secret"}, {Name: "zone", Type: "string"}},
}

func newCore(t *testing.T, mod func(*sdktest.Options)) *sdktest.Core {
	t.Helper()
	o := sdktest.Options{Manifest: testManifest, Config: map[string]any{"api_token": "secret-value-123", "zone": "example.com"}}
	if mod != nil {
		mod(&o)
	}
	return sdktest.NewCore(t, o)
}

func newClient(t *testing.T, core *sdktest.Core) *sdk.Client {
	t.Helper()
	c := sdk.CoreClient(core.Dir())
	t.Cleanup(c.Close)
	return c
}

func basePlugin() sdk.Plugin {
	// ExtensionPoints stays nil: the SDK derives it from the providers a test
	// sets (a plugin that only publishes lists none).
	return sdk.Plugin{Name: testManifest.Name, Version: testManifest.Version}
}

// serveUnix serves h on a Unix socket in a short temporary directory and
// returns a client for it.
func serveUnix(t *testing.T, h http.HandlerFunc) *sdk.Client {
	t.Helper()
	dir, err := os.MkdirTemp(shortBase(), "pp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	c := sdk.NewClient(path)
	t.Cleanup(c.Close)
	return c
}

func shortBase() string {
	if b := os.TempDir(); len(b) <= 60 {
		return b
	}
	return "/tmp"
}

func listenUnix(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// emptyDir returns a short temporary directory with no sockets in it.
func emptyDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(shortBase(), "pp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// dnsStub is a DNSProvider made of functions.
type dnsStub struct {
	present, cleanup func(context.Context, sdk.DNSChallenge) error
	converge         func(context.Context, sdk.ConvergeRequest) (sdk.ConvergeResponse, error)
}

func (d dnsStub) Present(ctx context.Context, c sdk.DNSChallenge) error {
	if d.present == nil {
		return nil
	}
	return d.present(ctx, c)
}

func (d dnsStub) Cleanup(ctx context.Context, c sdk.DNSChallenge) error {
	if d.cleanup == nil {
		return nil
	}
	return d.cleanup(ctx, c)
}

func (d dnsStub) Converge(ctx context.Context, r sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
	if d.converge == nil {
		return sdk.ConvergeResponse{}, nil
	}
	return d.converge(ctx, r)
}

type certStub func(context.Context, sdk.SignRequest) (sdk.SignResponse, error)

func (c certStub) Sign(ctx context.Context, r sdk.SignRequest) (sdk.SignResponse, error) {
	return c(ctx, r)
}

// recorder collects values from handler goroutines.
type recorder[T any] struct {
	mu sync.Mutex
	v  []T
}

func (r *recorder[T]) add(x T) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.v = append(r.v, x)
}

func (r *recorder[T]) all() []T {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]T(nil), r.v...)
}

// guard is a value shared between the test and handler goroutines.
type guard[T any] struct {
	mu sync.Mutex
	v  T
}

func (g *guard[T]) set(x T) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.v = x
}

func (g *guard[T]) get() T {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.v
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantCode(t *testing.T, what string, err error, code sdk.Code) {
	t.Helper()
	if !sdk.IsCode(err, code) {
		t.Fatalf("%s: want code %q, got %v", what, code, err)
	}
}
