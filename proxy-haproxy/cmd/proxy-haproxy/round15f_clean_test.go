//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
)

// Trial H4 as a test: every `clean` vector of the shared file goes through the
// REAL HAProxy with the very rules the frontends use (cleanPathRules), and its
// cleaned path in the encoded form must equal pathrule's. Needs the proxy named
// by PODOS_PROXY_BIN (a vector whose raw path cannot be written on a request
// line as it stands - a blank, a control byte, nothing - is not sent).

func proxyBin(t *testing.T) string {
	bin := os.Getenv("PODOS_PROXY_BIN")
	if bin == "" {
		bin = "/usr/local/sbin/haproxy"
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("no haproxy at %s", bin)
	}
	return bin
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startMini starts HAProxy on a configuration of one frontend whose rules are
// the cleaned-path rules and an answer that says the result.
func startMini(t *testing.T, bin string) int {
	port := freePort(t)
	var b strings.Builder
	r := func(s string) { b.WriteString("    " + s + "\n") }
	ret := func(status int, text, cond string) string {
		return fmt.Sprintf(`http-request return status %d content-type text/plain string "%s\n" %s`, status, text, cond)
	}
	fmt.Fprintf(&b, "global\n    nbthread 1\n    expose-experimental-directives\ndefaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n    timeout connect 5s\nfrontend f\n    bind 127.0.0.1:%d\n", port)
	cleanPathRules(r, ret, 16384)
	r(`http-request set-var(txn.ab) int(1) if p_amb`)
	r(`http-request set-var(txn.ab) int(1) if p_bsl`)
	r(`http-request return status 200 content-type text/plain lf-string "%[var(txn.ck)]|%[var(txn.ab)]|%[pathq]\n"`)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "h.cfg")
	if err := os.WriteFile(cfg, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-c", "-f", cfg).CombinedOutput(); err != nil || strings.Contains(string(out), "WARNING") {
		t.Fatalf("haproxy -c: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "-db", "-f", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			return port
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("haproxy did not listen")
	return 0
}

func rawGet(port int, raw string) (status int, body string, err error) {
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", raw)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	fmt.Sscanf(line, "HTTP/1.1 %d", &status)
	all, _ := io.ReadAll(br)
	_, body, _ = strings.Cut(string(all), "\r\n\r\n")
	return status, strings.TrimSpace(body), nil
}

func TestCleanPathVectorsThroughHAProxy(t *testing.T) {
	bin := proxyBin(t)
	data, err := os.ReadFile("../../../sdk/sdktest/testdata/rules15f.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := pathrule.LoadVectors(data)
	if err != nil {
		t.Fatal(err)
	}
	port := startMini(t, bin)
	sent := 0
	for _, c := range v.Clean {
		if c.Raw == "" || strings.ContainsAny(c.Raw, " \x00\r\n\t") {
			continue // cannot stand on a request line as written
		}
		sent++
		status, body, err := rawGet(port, c.Raw)
		if err != nil {
			t.Errorf("%q: %v", c.Raw, err)
			continue
		}
		// One departure, on the closed side: HAProxy's own parser refuses raw
		// 8-bit bytes in the request line with 400 before any rule runs, where
		// pathrule (and nginx) accept them. The same path written with percent
		// escapes ("/%c3%a9") is a vector too and agrees.
		if hasHighByte(c.Raw) {
			if status != 400 {
				t.Errorf("%q: raw 8-bit bytes: want HAProxy's own 400, got %d %q", c.Raw, status, body)
			}
			continue
		}
		if !c.OK {
			if status != 400 {
				t.Errorf("%q: invalid path: want 400, got %d %q", c.Raw, status, body)
			}
			continue
		}
		if status != 200 {
			t.Errorf("%q: want 200, got %d %q", c.Raw, status, body)
			continue
		}
		ck, rest, _ := strings.Cut(body, "|")
		amb, pathq, _ := strings.Cut(rest, "|")
		if want := pathrule.EncodePath(c.Clean); ck != want {
			t.Errorf("%q: cleaned path %q, pathrule gives %q", c.Raw, ck, want)
		}
		if gotAmb := amb == "1"; gotAmb != c.Ambiguous {
			t.Errorf("%q: ambiguous %v, pathrule says %v", c.Raw, gotAmb, c.Ambiguous)
		}
		if pathq != c.Raw {
			t.Errorf("%q: the request line was left as %q", c.Raw, pathq)
		}
	}
	if sent < 50 {
		t.Errorf("only %d of %d vectors were sent", sent, len(v.Clean))
	}
	t.Logf("%d of %d clean vectors sent to %s", sent, len(v.Clean), bin)
}

func hasHighByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}
