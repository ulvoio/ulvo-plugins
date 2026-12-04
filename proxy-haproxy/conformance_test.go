//go:build linux

//go:debug multipathtcp=0

package proxyhaproxy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// target builds the adapter and starts it for each case, with the real HAProxy
// named by PODOS_PROXY_BIN (default /usr/local/sbin/haproxy).
func target(t *testing.T) sdktest.ProxyTarget {
	bin := os.Getenv("PODOS_PROXY_BIN")
	if bin == "" {
		bin = "/usr/local/sbin/haproxy"
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("no haproxy at %s", bin)
	}
	// PODOS_PROXY_EXE names a ready adapter (the footprint is measured on the
	// binary the image ships, built with its flags).
	exe := os.Getenv("PODOS_PROXY_EXE")
	if exe == "" {
		exe = filepath.Join(t.TempDir(), "proxy-haproxy")
		if out, err := exec.Command("go", "build", "-tags", "podostest", "-o", exe, "./cmd/proxy-haproxy").CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
	}
	return sdktest.ProxyTarget{
		// Only what the design (stage-15c, 2.5) allows. The transfer-encoding case is
		// not listed: it stays unless the trial (Q1) says HAProxy removes Content-Length.
		Skip: map[string]string{
			"body_limit_413": "HAProxy cannot limit a chunked body exactly (three ways were tried); Content-Length is exact and stays tested by refused_requests_have_request_lines",
			"body_limit_at_mebibyte_sizes/chunked_over_limit": "the same gap as body_limit_413: a chunked body over the limit is let through; every other check of the case (Content-Length, chunked within the limit, 308, 404) holds",
			"transfer_encoding_with_content_length_refused":   "HAProxy 3.4.8 lets Transfer-Encoding win and drops Content-Length (trial Q1); the request is not smuggled, and the SDK suite (sdk/sdktest) has no replacement case for it yet",
		},
		Manifest: sdktest.Manifest{Name: "proxy-haproxy", Version: "0.1.0", Protocols: []string{"0.4"},
			ExtensionPoints: []string{"proxy"}, Capabilities: []string{"proxy"},
			Features: []string{"exact", "rewrite", "answer", "response_headers", "address", "guard",
				"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout", "weights", "edge", "lock", "console"}},
		Control: func(dir string) sdktest.ProxyTestControl {
			if os.Getenv("PODOS_PROXY_EXE") != "" && !exeHasHooks(exe) {
				return nil // the image's adapter is a product build: no fault hooks
			}
			return control{dir}
		},
		Start: func(t testing.TB, dir string) func() {
			work, err := os.MkdirTemp("", "ph")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe)
			cmd.Env = append(os.Environ(), "PODOS_PLUGIN_DIR="+dir, "PODOS_PLUGIN_SAME_PIDNS=1", "PODOS_PROXY_DIR="+work, "PODOS_PROXY_BIN="+bin)
			cmd.Stderr = stderrFor(dir)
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
