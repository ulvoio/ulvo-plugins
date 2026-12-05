package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
	"github.com/ulvoio/ulvo-plugins/sdk/sdktest"
)

const (
	testServerID = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	otherServer  = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	apiToken     = "cf-api-token-0123456789abcdef"
	edgeTarget   = "10.99.0.1:7892"
	connectionID = "01J9PROJECTID"
	serverAddr   = "203.0.113.10"
)

// TestMain lets the test binary act as cloudflared: a test never runs the
// real one.
func TestMain(m *testing.M) {
	if os.Getenv("CF_STUB") == "1" {
		runStub()
		return
	}
	os.Exit(m.Run())
}

// stubReport is what the stub tells the test about how it was started.
type stubReport struct {
	Args       []string
	Env        []string
	TokenFile  string
	TokenMode  string
	Token      string
	SocketFDs  []int
	OtherFDs   int
	MetricsURL string
}

func runStub() {
	rep := stubReport{Args: os.Args[1:], Env: os.Environ()}
	rep.TokenFile = os.Getenv("TUNNEL_TOKEN_FILE")
	if st, err := os.Stat(rep.TokenFile); err == nil {
		rep.TokenMode = st.Mode().Perm().String()
	}
	if b, err := os.ReadFile(rep.TokenFile); err == nil {
		rep.Token = string(b)
	}
	for fd := 3; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) == nil {
			if st.Mode&syscall.S_IFMT == syscall.S_IFSOCK {
				rep.SocketFDs = append(rep.SocketFDs, fd)
			} else {
				rep.OtherFDs++
			}
		}
	}
	addr := ""
	for i, a := range os.Args {
		if a == "--metrics" && i+1 < len(os.Args) {
			addr = os.Args[i+1]
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "# HELP x\ncloudflared_tunnel_ha_connections 4\n")
	})
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		os.Exit(3)
	}
	b, _ := json.Marshal(rep)
	_ = os.WriteFile(os.Getenv("CF_STUB_REPORT")+".tmp", b, 0o600)
	_ = os.Rename(os.Getenv("CF_STUB_REPORT")+".tmp", os.Getenv("CF_STUB_REPORT"))
	go http.Serve(ln, mux)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM)
	<-c
}

type env struct {
	t      *testing.T
	fake   *fakecf.Fake
	core   *sdktest.Core
	p      *plugin
	run    *sdktest.Running
	report string
	dir    string

	// dns/present's waits: the lookup sees what the fake holds unless hidden;
	// the sleeps are counted, not slept.
	mu        sync.Mutex
	hidden    bool
	lookups   int
	sleeps    []time.Duration
	seenAfter int // the lookup sees the value only from its Nth call (0: at once)
}

func (e *env) visibleTXT(name string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lookups++
	if e.hidden || e.lookups < e.seenAfter {
		return nil
	}
	var out []string
	for _, z := range []string{"example.com", "other.org"} {
		for _, r := range e.fake.Records(z) {
			if r.Type == "TXT" && r.Name == name {
				out = append(out, r.Content)
			}
		}
	}
	return out
}

type envOpts struct {
	tunnel   string
	settings map[string]string
	noToken  bool
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// newEnv starts the whole plugin beside sdktest's fake core and the fake
// Cloudflare. The stub stands in for cloudflared.
func newEnv(t *testing.T, o envOpts) *env {
	t.Helper()
	e := &env{t: t, fake: fakecf.New(apiToken), dir: t.TempDir()}
	t.Cleanup(e.fake.Close)
	e.report = e.dir + "/report.json"
	e.p = newPlugin(options{
		apiBase: e.fake.URL(), allowPrivate: true,
		bin: os.Args[0], secretsDir: e.dir, metricsAddr: freeAddr(t),
		childEnv:   []string{"CF_STUB=1", "CF_STUB_REPORT=" + e.report},
		backoffMin: 20 * time.Millisecond, backoffMax: 100 * time.Millisecond,
		restTTL: time.Minute, retryWait: time.Millisecond,
		certsURL:  func(string) string { return e.fake.CertsURL() },
		sleep:     func(ctx context.Context, d time.Duration) error { return ctx.Err() },
		lookupTXT: func(_ context.Context, name string) ([]string, error) { return e.visibleTXT(name), nil },
		dnsSleep: func(ctx context.Context, d time.Duration) error {
			e.mu.Lock()
			e.sleeps = append(e.sleeps, d)
			e.mu.Unlock()
			return ctx.Err()
		},
	})
	settings := map[string]any{"tunnel": "on"}
	if o.tunnel != "" {
		settings["tunnel"] = o.tunnel
	}
	for k, v := range o.settings {
		settings[k] = v
	}
	secrets := map[string]any{"api_token": apiToken}
	if o.noToken {
		secrets = map[string]any{}
	}
	e.core = sdktest.NewCore(t, sdktest.Options{
		Manifest: sdktest.Manifest{
			Name: pluginName, Version: pluginVersion, Protocols: []string{sdk.ProtocolVersion},
			ExtensionPoints: []string{sdk.ExtEdge, sdk.ExtDNS, sdk.ExtCertificates, sdk.ExtLogin, sdk.ExtEdgeRules, sdk.ExtCache, sdk.ExtStorage},
			Capabilities:    []string{sdk.CapEdge, sdk.CapDNS, sdk.CapCertificates},
			Config:          []sdktest.ConfigField{{Name: "secrets", Type: "secret"}},
			Actions:         []string{"connect", "status", "disconnect", "console"},
		},
		Config: map[string]any{
			"settings": settings, "secrets": secrets, "server_id": testServerID,
			"connection": "project/shop", "connection_id": connectionID, "edge_target": edgeTarget,
		},
		Speaks: []string{sdk.ProtocolVersion},
	})
	e.run = e.core.StartReady(e.p.sdkPlugin())
	t.Cleanup(func() { _ = e.run.Stop(); e.p.shutdown() })
	return e
}

func (e *env) action(name string) ([]string, map[string]string, error) {
	e.t.Helper()
	return e.core.ActionResult(context.Background(), name, nil)
}

func (e *env) converge(hosts ...string) []sdk.EdgeAnswer {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID}
	for _, h := range hosts {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"})
	}
	res, err := e.core.EdgeConverge(context.Background(), req)
	if err != nil {
		e.t.Fatalf("converge %v: %v", hosts, err)
	}
	return res.Hosts
}

func (e *env) waitReport() stubReport {
	e.t.Helper()
	for i := 0; i < 200; i++ {
		if b, err := os.ReadFile(e.report); err == nil {
			var r stubReport
			if json.Unmarshal(b, &r) == nil {
				return r
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	e.t.Fatal("the stub cloudflared never reported")
	return stubReport{}
}

func kinds(as []sdk.EdgeAnswer) string {
	var parts []string
	for _, a := range as {
		parts = append(parts, a.Host+"="+a.Kind)
	}
	return strings.Join(parts, " ")
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
