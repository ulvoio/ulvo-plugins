//go:build linux

//go:debug multipathtcp=0

package proxynginx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// testPlugin is a plugin started by Start: its working directory, where the
// flag file and ctl.sock are, and everything it wrote to stderr.
type testPlugin struct {
	work   string
	mu     sync.Mutex
	stderr bytes.Buffer
}

func (p *testPlugin) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = os.Stderr.Write(b)
	return p.stderr.Write(b)
}

var (
	plugins   = map[string]*testPlugin{} // by the plugin dir the core handed it
	pluginsMu sync.Mutex
)

// testControl is the sdktest.ProxyTestControl of the test build: a flag file
// for the write of the records, and hook keys in the hosts dictionary (over
// ctl.sock) for the scripts. The adapter has the hooks only when it is built
// with the tag podostest, which this test does.
type testControl struct{ p *testPlugin }

func (c testControl) FailNextAuthWrite() {
	_ = os.WriteFile(filepath.Join(c.p.work, "fail-auth-next"), nil, 0o600)
}

func (c testControl) setHost(set map[string]string, del []string) {
	body, _ := json.Marshal(map[string]any{"z": "hosts", "set": set, "del": del})
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", filepath.Join(c.p.work, "ctl.sock"))
		}}}
	resp, err := cl.Post("http://ctl/set", "application/json", bytes.NewReader(body))
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (c testControl) LoseCounters(on bool) {
	if on {
		c.setHost(map[string]string{" lose": "1"}, nil)
	} else {
		c.setHost(nil, []string{" lose"})
	}
}

func (c testControl) ThrowInScripts(on bool, text string) {
	if on {
		c.setHost(map[string]string{" throw": text}, nil)
	} else {
		c.setHost(nil, []string{" throw"})
	}
}

func (c testControl) Stderr() string {
	c.p.mu.Lock()
	defer c.p.mu.Unlock()
	return c.p.stderr.String()
}

// target builds the adapter and starts it for each case, with the real nginx
// named by PODOS_PROXY_BIN (default /usr/sbin/nginx).
func target(t *testing.T) sdktest.ProxyTarget {
	bin := os.Getenv("PODOS_PROXY_BIN")
	if bin == "" {
		bin = "/usr/sbin/nginx"
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("no nginx at %s", bin)
	}
	// An nginx without the njs module (a distribution's own package) cannot
	// run the plugin: it would exit at every start.
	mod := os.Getenv("PODOS_PROXY_JS_MODULE")
	if mod == "" {
		mod = "/usr/lib/nginx/modules/ngx_http_js_module.so"
	}
	if _, err := os.Stat(mod); err != nil {
		t.Skipf("the nginx at %s has no njs module at %s", bin, mod)
	}
	// PODOS_PROXY_EXE names a ready adapter (the footprint is measured on the
	// binary the image ships, built with its flags).
	exe := os.Getenv("PODOS_PROXY_EXE")
	if exe == "" {
		exe = filepath.Join(t.TempDir(), "proxy-nginx")
		if out, err := exec.Command("go", "build", "-tags", "podostest", "-o", exe, "./cmd/proxy-nginx").CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
	}
	return sdktest.ProxyTarget{
		Control: func(dir string) sdktest.ProxyTestControl {
			if os.Getenv("PODOS_PROXY_EXE") != "" && !exeHasHooks(exe) {
				return nil // the image's adapter is a product build: no fault hooks
			}
			pluginsMu.Lock()
			defer pluginsMu.Unlock()
			if p := plugins[dir]; p != nil {
				return testControl{p}
			}
			return nil
		},
		Skip: map[string]string{
			"body_limit_413":                      "nginx cannot take client_max_body_size from a variable: a streamed (chunked) body is limited by the next tier above the route's limit (1 MiB, 32 MiB, 1 GiB, 16 GiB); Content-Length is exact",
			"no_version_in_server_or_error_pages": "nginx names itself in \"Server: nginx\" (no version) and in the error pages it makes itself before a server is chosen; only the headers-more module or an own build would change that",
			"server_and_powered_by_removed":       "nginx always sends its own \"Server: nginx\" (no version); the application's Server and X-Powered-By are removed, but removing nginx's own needs the third-party headers-more module, which the official image does not have",
		},
		Manifest: sdktest.Manifest{Name: "proxy-nginx", Version: "0.1.0", Protocols: []string{"0.4"},
			ExtensionPoints: []string{"proxy"}, Capabilities: []string{"proxy"},
			Features: []string{"exact", "rewrite", "answer", "response_headers", "address", "guard",
				"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout", "weights", "edge", "lock", "console"}},
		Start: func(t testing.TB, dir string) func() {
			work, err := os.MkdirTemp("", "pn")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe)
			cmd.Env = append(os.Environ(), "PODOS_PLUGIN_DIR="+dir, "PODOS_PLUGIN_SAME_PIDNS=1", "PODOS_PROXY_DIR="+work, "PODOS_PROXY_BIN="+bin)
			tp := &testPlugin{work: work}
			cmd.Stderr = tp
			pluginsMu.Lock()
			plugins[dir] = tp
			pluginsMu.Unlock()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			return func() {
				_ = cmd.Process.Signal(os.Interrupt)
				_ = cmd.Wait()
				_ = os.RemoveAll(work)
			}
		},
	}
}

func TestConformance(t *testing.T) { sdktest.RunProxyConformance(t, target(t)) }
func TestHardening(t *testing.T)   { sdktest.RunProxyHardening(t, target(t)) }

// TestHold keeps the proxy up with 10 routes for a measurement of its memory
// and idle CPU: PODOS_HOLD_READY and PODOS_HOLD_STOP name the marker files.
func TestHold(t *testing.T) {
	ready := os.Getenv("PODOS_HOLD_READY")
	if ready == "" {
		t.Skip("PODOS_HOLD_READY is not set")
	}
	sdktest.HoldProxy(t, target(t), 10, ready, os.Getenv("PODOS_HOLD_STOP"), 600*time.Second)
}
