//go:build linux

//go:debug multipathtcp=0

package proxynginx_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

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
		if out, err := exec.Command("go", "build", "-o", exe, "./cmd/proxy-nginx").CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
	}
	return sdktest.ProxyTarget{
		Skip: map[string]string{
			"body_limit_413":                      "nginx cannot take client_max_body_size from a variable: a streamed (chunked) body is limited by the next tier above the route's limit (1 MiB, 32 MiB, 1 GiB, 16 GiB); Content-Length is exact",
			"no_version_in_server_or_error_pages": "nginx names itself in \"Server: nginx\" (no version) and in the error pages it makes itself before a server is chosen; only the headers-more module or an own build would change that",
			"server_and_powered_by_removed":       "nginx always sends its own \"Server: nginx\" (no version); the application's Server and X-Powered-By are removed, but removing nginx's own needs the third-party headers-more module, which the official image does not have",
		},
		Manifest: sdktest.Manifest{Name: "proxy-nginx", Version: "0.1.0", Protocols: []string{"0.3"},
			ExtensionPoints: []string{"proxy"}, Capabilities: []string{"proxy"},
			Features: []string{"exact", "rewrite", "answer", "response_headers", "address", "guard"}},
		Start: func(t testing.TB, dir string) func() {
			work, err := os.MkdirTemp("", "pn")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe)
			cmd.Env = append(os.Environ(), "PODOS_PLUGIN_DIR="+dir, "PODOS_PROXY_DIR="+work, "PODOS_PROXY_BIN="+bin)
			cmd.Stderr = os.Stderr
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
