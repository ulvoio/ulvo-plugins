//go:build linux

package proxyhaproxy_test

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// rssKiB is the resident memory of the one haproxy process of the test (the
// test machine runs no other).
func rssKiB(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("pgrep", "-x", "haproxy").Output()
	if err != nil {
		t.Fatalf("no haproxy process: %v", err)
	}
	pids := strings.Fields(string(out))
	if len(pids) != 1 {
		t.Skipf("%d haproxy processes: the measurement needs one", len(pids))
	}
	st, err := os.ReadFile("/proc/" + pids[0] + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var kib int
	for _, ln := range strings.Split(string(st), "\n") {
		if strings.HasPrefix(ln, "VmRSS:") {
			kib, _ = strconv.Atoi(strings.Fields(ln)[1])
		}
	}
	return kib
}

// The footprint of the edge frontend with no edge host: the same table of one
// host served (a) with no edge listener, (b) with the listener and a table
// without an edge section (a frontend that answers 421), (c) with the listener
// and the section but no edge host (the full frontend). Logged, not asserted.
func TestEdgeFrontendMemoryNoEdgeHost(t *testing.T) {
	if os.Getenv("PODOS_MEASURE") == "" {
		t.Skip("PODOS_MEASURE is not set")
	}
	measure := func(name string, tweak func([]string) []string, edge bool) {
		t.Run(name, func(t *testing.T) {
			r := newRigFeatures(t, 32768, tweak)
			if edge {
				r.table.Edge = &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"}
			}
			r.table.Generation = 1
			if _, err := r.core.ProxyApply(r.ctx, r.table); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			for i := 0; i < 20; i++ {
				resp, err := http.Get("http://" + r.core.HTTPAddr() + "/")
				if err == nil {
					resp.Body.Close()
				}
			}
			t.Logf("MEMORY %s: haproxy VmRSS %d KiB", name, rssKiB(t))
		})
	}
	measure("a_no_edge_listener", func(f []string) []string { return slices.DeleteFunc(f, func(s string) bool { return s == "edge" }) }, false)
	measure("b_listener_no_edge_section", nil, false)
	measure("c_listener_and_section_no_edge_host", nil, true)
}

// Round 14a: HAProxy is started again with -sf at a reload; the third socket
// (the edge listener, descriptor 5) must be served by the new process as the
// first two are, and a change of an edge host or of its peer is a map update
// over the runtime socket (no reload).
func TestEdgeSocketSurvivesReloadAndPeerChangeIsRuntime(t *testing.T) {
	r := newRig(t, 16384)
	core, logs, ctx, table, be := r.core, r.logs, r.ctx, r.table, r.be
	if core.EdgeAddr() == "" {
		t.Skip("the fake core has no edge listener")
	}
	table.Edge = &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"}
	table.Hosts = append(table.Hosts, sdk.ProxyHost{Host: "e.test", TLS: "off", RedirectHTTPS: true, EdgePeer: "127.0.0.2"})
	table.Routes = append(table.Routes, sdk.ProxyRoute{ID: "e1", Host: "e.test", Path: "/", Backends: be})
	apply := func(gen uint64) {
		t.Helper()
		table.Generation = gen
		if _, err := core.ProxyApply(ctx, table); err != nil {
			t.Fatalf("apply %d: %v\n%s", gen, err, logs.String())
		}
	}
	edge := func(peer string) int {
		t.Helper()
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(peer)}}
		c, err := d.Dial("tcp", core.EdgeAddr())
		if err != nil {
			t.Skipf("cannot connect from %s: %v", peer, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: e.test\r\nCF-Connecting-IP: 203.0.113.7\r\nConnection: close\r\n\r\n")
		data, _ := io.ReadAll(c)
		var code int
		if len(data) >= 12 {
			for _, ch := range data[9:12] {
				code = code*10 + int(ch-'0')
			}
		}
		return code
	}
	plain := func() int {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+core.HTTPAddr()+"/", nil)
		req.Host = "a.test"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	how := regexp.MustCompile(`how\W+(\w+)`)
	last := func() string {
		m := how.FindAllStringSubmatch(logs.String(), -1)
		if len(m) == 0 {
			return ""
		}
		return m[len(m)-1][1]
	}
	waitHow := func(n int) {
		for i := 0; i < 100 && len(how.FindAllString(logs.String(), -1)) < n; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	}
	apply(1)
	waitHow(1)
	if got := edge("127.0.0.2"); got != 200 {
		t.Fatalf("edge before the reload: %d\n%s", got, logs.String())
	}
	if got := edge("127.0.0.3"); got != 421 {
		t.Errorf("edge, wrong peer: %d", got)
	}
	// a change of the peer: a map update, no reload
	table.Hosts[1].EdgePeer = "127.0.0.3"
	apply(2)
	waitHow(2)
	if h := last(); h != "runtime" {
		t.Errorf("a changed peer was applied by %q, want runtime", h)
	}
	if a, b := edge("127.0.0.2"), edge("127.0.0.3"); a != 421 || b != 200 {
		t.Errorf("after the peer change: old %d (want 421), new %d (want 200)", a, b)
	}
	// a change of the head (the visitor header's name) is a reload with -sf
	table.Edge.VisitorHeader = "x-visitor"
	apply(3)
	waitHow(3)
	if h := last(); h != "reload" {
		t.Fatalf("a changed visitor header was applied by %q, want reload", h)
	}
	if got := edge("127.0.0.3"); got != 400 { // the old header name is no longer the one
		t.Errorf("edge after the reload with the old header name: %d, want 400", got)
	}
	// the third socket is served by the new process: its name is the new one
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.3")}}
	c, err := d.Dial("tcp", core.EdgeAddr())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: e.test\r\nX-Visitor: 203.0.113.9\r\nConnection: close\r\n\r\n")
	data, _ := io.ReadAll(c)
	c.Close()
	if !strings.HasPrefix(string(data), "HTTP/1.1 200") {
		t.Errorf("edge after the reload with the new header name: %q", data)
	}
	if got := plain(); got != 200 {
		t.Errorf("port 80 after the reload: %d", got)
	}
	// the host as the public frontends take it: an absolute-URI target replaces
	// Host; a port in either is 421 on the edge
	raw := func(req string) string {
		c, err := d.Dial("tcp", core.EdgeAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, req)
		b, _ := io.ReadAll(c)
		return string(b)
	}
	tail := "X-Visitor: 203.0.113.9\r\nConnection: close\r\n\r\n"
	// HAProxy's own parser answers 400 when the target's authority and Host differ
	if got := raw("GET http://e.test/ HTTP/1.1\r\nHost: other.test\r\n" + tail); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Errorf("absolute URI and Host differ: %.20q, want 400", got)
	}
	if got := raw("GET http://e.test/ HTTP/1.1\r\nHost: e.test\r\n" + tail); !strings.HasPrefix(got, "HTTP/1.1 200") {
		t.Errorf("absolute URI naming the edge host: %.20q", got)
	}
	if got := raw("GET http://e.test:8443/ HTTP/1.1\r\nHost: e.test:8443\r\n" + tail); !strings.HasPrefix(got, "HTTP/1.1 421") {
		t.Errorf("absolute URI with a port: %.20q, want 421", got)
	}
}
