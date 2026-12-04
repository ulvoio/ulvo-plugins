//go:build linux

package proxyhaproxy_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// Round 15f-1: a change of any rule field of a route is made over the runtime
// socket (maps only), with no reload. The adapter logs how each table was
// applied; the test reads those lines from its own child.
type rig struct {
	core  *sdktest.Core
	logs  *lockedBuf
	ctx   context.Context
	table sdk.ProxyTable
	be    []sdk.ProxyBackend
}

// newRig starts the adapter with the real HAProxy and a table of one host.
func newRig(t *testing.T, headerBytes int) *rig { return newRigFeatures(t, headerBytes, nil) }

// newRigFeatures is newRig with the manifest's features changed by tweak
// (the edge listener exists only for a manifest that names the feature "edge").
func newRigFeatures(t *testing.T, headerBytes int, tweak func(features []string) []string) *rig {
	tg := target(t)
	if tweak != nil {
		tg.Manifest.Features = tweak(append([]string{}, tg.Manifest.Features...))
	}
	bin := os.Getenv("PODOS_PROXY_BIN")
	if bin == "" {
		bin = "/usr/local/sbin/haproxy"
	}
	exe := filepath.Join(t.TempDir(), "proxy-haproxy")
	if out, err := exec.Command("go", "build", "-o", exe, "./cmd/proxy-haproxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	core := sdktest.NewCore(t, sdktest.Options{Manifest: tg.Manifest})
	work := t.TempDir()
	logs := &lockedBuf{}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "PODOS_PLUGIN_DIR="+core.Dir(), "PODOS_PLUGIN_SAME_PIDNS=1", "PODOS_PROXY_DIR="+work, "PODOS_PROXY_BIN="+bin)
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() })
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	if err := core.WaitHello(ctx); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil && core.Health(ctx) != nil {
		time.Sleep(20 * time.Millisecond)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") }))
	be := []sdk.ProxyBackend{{Addr: ln.Addr().String(), Weight: 1}}
	table := sdk.ProxyTable{DaemonBackend: ln.Addr().String(),
		Limits: sdk.ProxyLimits{HeaderBytes: headerBytes, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120, BodyIdleTimeoutSeconds: 60,
			DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts: []sdk.ProxyHost{{Host: "a.test", TLS: "off", Guarded: true}},
		Routes: []sdk.ProxyRoute{{ID: "r1", Host: "a.test", Path: "/", Backends: be},
			{ID: "r2", Host: "a.test", Path: "/x", Backends: be}}}
	return &rig{core: core, logs: logs, ctx: ctx, table: table, be: be}
}

func TestRuleChangesDoNotReload(t *testing.T) {
	r := newRig(t, 16384)
	core, logs, ctx, table, be := r.core, r.logs, r.ctx, r.table, r.be
	apply := func(gen int) {
		t.Helper()
		table.Generation = uint64(gen)
		if _, err := core.ProxyApply(ctx, table); err != nil {
			t.Fatalf("apply %d: %v", gen, err)
		}
	}
	how := regexp.MustCompile(`how\W+(\w+)`)
	count := func() (n map[string]int) {
		n = map[string]int{}
		for _, m := range how.FindAllStringSubmatch(logs.String(), -1) {
			n[m[1]]++
		}
		return n
	}
	apply(1)
	base := count()
	if base["start"] != 1 {
		t.Fatalf("first apply: %v\n%s", base, logs.String())
	}
	steps := []struct {
		name string
		do   func()
	}{
		{"rewrite", func() { table.Routes[1].Rewrite = "/y" }},
		{"exact", func() { table.Routes[1].Exact = true }},
		{"answer", func() { table.Routes[1].Rewrite, table.Routes[1].Answer = "", &sdk.ProxyAnswer{Status: 410} }},
		{"redirect", func() {
			table.Routes[1].Answer = &sdk.ProxyAnswer{Status: 302, Location: "https://e.org/a", KeepPath: true}
		}},
		{"headers", func() {
			table.Routes[1].Answer = nil
			table.Routes[1].ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{{"X-A", "1"}}, Remove: []string{"Server-Timing"}}
		}},
		{"address", func() {
			table.Routes[0].Allow, table.Routes[0].AllowSet, table.Routes[0].Deny = []string{"127.0.0.0/8", "::1/128"}, true, []string{"10.0.0.0/8"}
		}},
		{"limits", func() { table.Routes[0].MaxBodyBytes, table.Routes[0].ResponseTimeoutSeconds = 1<<20, 60 }},
		{"guard off", func() { table.Hosts[0].Guarded = false }},
		{"a rule removed", func() { table.Routes[1] = sdk.ProxyRoute{ID: "r2", Host: "a.test", Path: "/x", Backends: be} }},
		{"a closed rule", func() { table.Routes[1].Rewrite = "/bad path" }},
	}
	for i, s := range steps {
		s.do()
		before := count()
		apply(i + 2)
		// the adapter logs "table applied" a moment after the answer: wait for it
		// (under load the next step's line was counted as this one's, 2026-11-30)
		after := count()
		for tries := 0; tries < 100 && after["runtime"]+after["reload"] == before["runtime"]+before["reload"]; tries++ {
			time.Sleep(20 * time.Millisecond)
			after = count()
		}
		if after["reload"] != before["reload"] || after["start"] != 1 || after["runtime"] != before["runtime"]+1 {
			t.Errorf("%s: before %v after %v", s.name, before, after)
		} else {
			t.Logf("%-16s runtime, no reload", s.name)
		}
	}
	if len(strings.TrimSpace(logs.String())) == 0 {
		t.Error("no log from the adapter")
	}
}

// The largest records a route can have on the smallest buffer HTTP/2 allows
// (header_bytes 15360, a 16,384 byte buffer, so a line of at most 15,872 bytes):
// a record of about 12,400 bytes (two header values of 2,048 bytes that are all
// escaped) goes in as one map line over the runtime socket with no reload and
// is served; one of about 18,500 bytes does not fit, and closes that route
// only, with 503, named in Refused.
func TestLargestRuleRecordOverTheSocket(t *testing.T) {
	r := newRig(t, 15360)
	table, core, ctx := r.table, r.core, r.ctx
	if _, err := core.ProxyApply(ctx, table); err != nil {
		t.Fatalf("%v\n%s", err, r.logs.String())
	}
	item := func(name string) [2]string { return [2]string{name, strings.Repeat("!", 2048)} }
	get := func() *http.Response {
		req, _ := http.NewRequest("GET", "http://"+core.HTTPAddr()+"/x", nil)
		req.Host = "a.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	table.Generation = 2
	table.Routes[1].ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{item("X-Big-A"), item("X-Big-B")}}
	ap, err := core.ProxyApply(ctx, table)
	if err != nil || len(ap.Refused) != 0 {
		t.Fatalf("two large values: %v %+v\n%s", err, ap.Refused, r.logs.String())
	}
	resp := get()
	if resp.StatusCode != 200 || len(resp.Header.Get("X-Big-A")) != 2048 || len(resp.Header.Get("X-Big-B")) != 2048 {
		t.Errorf("two large values: status %d, A %d bytes, B %d bytes", resp.StatusCode, len(resp.Header.Get("X-Big-A")), len(resp.Header.Get("X-Big-B")))
	}
	table.Generation = 3
	table.Routes[1].ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{item("X-Big-A"), item("X-Big-B"), item("X-Big-C")}}
	ap, err = core.ProxyApply(ctx, table)
	if err != nil || len(ap.Refused) != 1 || ap.Refused[0].ID != "r2" {
		t.Fatalf("three large values: %v %+v", err, ap.Refused)
	}
	t.Logf("refused: %+v", ap.Refused)
	if resp := get(); resp.StatusCode != 503 {
		t.Errorf("the route that did not fit answers %d, want 503", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", "http://"+core.HTTPAddr()+"/", nil)
	req.Host = "a.test"
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Errorf("the other route: %v", err)
	}
	if strings.Count(r.logs.String(), "how=reload")+strings.Count(r.logs.String(), `"how":"reload"`) != 0 {
		t.Errorf("a large record caused a reload:\n%s", r.logs.String())
	}
}
