//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

// The fix round of 15f-1 on the real nginx: a zone that is too small (S7), what
// one request costs the only worker by the shape of its path (M6, L6), the mode
// of the control socket, and the X-Accel-* headers (S1).

func workerPID(t *testing.T, master int64) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", master, master))
	if err != nil {
		t.Skipf("no list of the master's children: %v", err)
	}
	f := strings.Fields(string(b))
	if len(f) != 1 {
		t.Fatalf("want one worker, the master has the children %q", f)
	}
	pid, _ := strconv.Atoi(f[0])
	return pid
}

// cpuTicks is utime+stime of a process in clock ticks (100 a second).
func cpuTicks(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:]) // after "(comm) "
	u, _ := strconv.Atoi(f[11])
	k, _ := strconv.Atoi(f[12])
	return u + k
}

// rssKB is the resident set of a process.
func rssKB(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
			n, _ := strconv.Atoi(strings.Fields(v)[0])
			return n
		}
	}
	return 0
}

// keepAlive sends n requests for target one after the other on one connection
// and returns the status of the last.
func (r *rig) keepAlive(host, target string, n int) int {
	r.t.Helper()
	req := "GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	st := 0
	for n > 0 {
		// nginx closes a connection after keepalive_requests (1000) requests
		k := min(n, 900)
		n -= k
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.port))
		if err != nil {
			r.t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Minute))
		br := bufio.NewReader(c)
		for range k {
			if _, err := io.WriteString(c, req); err != nil {
				r.t.Fatal(err)
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				r.t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			st = resp.StatusCode
		}
		c.Close()
	}
	return st
}

// M6, L6: the cost of a request, by the shape of its path. The worker's CPU is
// read from /proc before and after a run of requests on one connection. A
// path of 30,000 bytes (15,000 segments) cost a second of CPU and 686 MB
// before the walk was bounded; it must not cost more than a few milliseconds
// now, and the worker's memory must not grow with it.
func TestRequestCostByPathShape(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	one := []sdk.ProxyBackend{{Addr: addr, Weight: 1}}
	adm := sdk.ProxyRoute{ID: "r-adm", Host: "g.test", Path: "/admin", Backends: one, Deny: []string{"10.0.0.0/8"}}
	tbl := testTable([]sdk.ProxyHost{{Host: "plain.test", TLS: "off"}, {Host: "g.test", TLS: "off", Guarded: true}}, []sdk.ProxyRoute{
		{ID: "r-0", Host: "plain.test", Path: "/", Backends: one},
		{ID: "r-g", Host: "g.test", Path: "/", Backends: one}, adm})
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	w := workerPID(t, r.n.pid.Load())
	r.keepAlive("plain.test", "/warm", 200)

	measure := func(name, host, path string, n int) float64 {
		before := cpuTicks(t, w)
		if st := r.keepAlive(host, path, n); st != 200 && st != 400 {
			t.Errorf("%s: status %d", name, st)
		}
		us := float64(cpuTicks(t, w)-before) * 10000 / float64(n) // a tick is 10 ms
		t.Logf("%-34s %8.0f us of worker CPU a request (%d requests)", name, us, n)
		return us
	}
	short := measure("no rules, /a/b/c", "plain.test", "/a/b/c", 5000)
	measure("no rules, /a/b/c/./d (slow path)", "plain.test", "/a/b/c/./d", 5000)
	measure("no rules, /a/%41/c (slow path)", "plain.test", "/a/%41/c", 5000)
	measure("no rules, 100 segments", "plain.test", strings.Repeat("/a", 100), 2000)
	measure("guarded, /a/b/c", "g.test", "/a/b/c", 5000)
	rssBefore := rssKB(t, w)
	long := measure("no rules, 15000 segments (30 KB)", "plain.test", strings.Repeat("/a", 15000), 200)
	measure("guarded, 15000 segments (30 KB)", "g.test", strings.Repeat("/a", 15000), 200)
	measure("no rules, 30 KB of /a/./", "plain.test", strings.Repeat("/a/.", 7500), 100)
	grew := rssKB(t, w) - rssBefore
	t.Logf("the worker's resident set grew by %d KB over the long paths", grew)
	if long > 5000 {
		t.Errorf("a path of 30,000 bytes costs %.0f us of the only worker; at most 5,000 (it was 1,000,000)", long)
	}
	if grew > 20<<10 {
		t.Errorf("the worker grew by %d KB over the long paths; at most 20 MB (it was 686 MB)", grew)
	}
	_ = short
}

// S7 on the real nginx: a routes zone that cannot hold the next table is
// refused before anything is written, and the table in force stays whole.
func TestSmallZoneKeepsTheOldTable(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	one := []sdk.ProxyBackend{{Addr: addr, Weight: 1}}
	build := func(prefix string, n int) sdk.ProxyTable {
		routes := []sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", Backends: one},
			{ID: "r-adm", Host: "shop.test", Path: "/admin", Backends: one, Deny: []string{"127.0.0.0/8"}}}
		for i := 0; i < n; i++ {
			routes = append(routes, sdk.ProxyRoute{ID: fmt.Sprintf("r-%s%d", prefix, i), Host: "shop.test", Path: fmt.Sprintf("/%s%d", prefix, i), Backends: one})
		}
		return testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off", Guarded: true}}, routes)
	}
	// the smallest zone nginx takes is a few pages: the first table fills about half
	rigZone = "256k"
	t.Cleanup(func() { rigZone = "" })
	small := build("a", 300)
	r := newRig(t, small, map[string]*testBackend{"a": bk})
	_, capacity, free := r.zoneUse()
	t.Logf("zone of %d bytes, %d free with the first table", capacity, free)
	big := build("b", 3000) // far more than the zone can take beside the first table
	big.Generation = 2
	// push the big table the way Apply does: the refusal must come from push
	w, ids := splitWanted(t, big)
	err := r.p.push(t.Context(), w, ids, 2)
	if err == nil || !strings.Contains(err.Error(), "too small") {
		t.Fatalf("want a refusal because the zone is too small, got %v", err)
	}
	t.Logf("refused: %v", err)
	if rp := r.do("GET", "/admin", "shop.test", "127.0.0.1", nil, 0); rp.status != 403 {
		t.Errorf("/admin after the refused table: %d, want 403 (the old table whole)", rp.status)
	}
	if rp := r.do("GET", "/a299", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("/a299 of the old table after the refused table: %d", rp.status)
	}
	if got, _, _ := r.zoneUse(); got != 300+2 {
		t.Errorf("the zone holds %d routes after the refusal, want 302 (the old table)", got)
	}
	// a table that fits still goes in
	if _, n := r.apply(build("c", 10)); n != 1 { // the rule route is /admin
		t.Errorf("rule routes %d", n)
	}
	if rp := r.do("GET", "/c9", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("/c9 after the table that fits: %d", rp.status)
	}
}

// The control socket can rewrite the whole table: only its owner may connect.
func TestControlSocketIsPrivate(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	r := newRig(t, testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}},
		[]sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: addr}}}}), map[string]*testBackend{"a": bk})
	fi, err := os.Stat(filepath.Join(r.dir, "ctl.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("ctl.sock has mode %o, want 600", m)
	}
}

// S1: the X-Accel-* answer headers of a backend are ignored, and none reaches
// the visitor.
func TestAccelHeadersAreNotPassedOn(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", map[string]string{"X-Accel-Redirect": "/.podos-act/403", "X-Accel-Buffering": "no",
		"X-Accel-Expires": "5", "X-Accel-Limit-Rate": "10", "X-Accel-Charset": "koi8-r"})
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	r := newRig(t, testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}},
		[]sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: addr}}}}), map[string]*testBackend{"a": bk})
	rp := r.do("GET", "/x", "shop.test", "127.0.0.1", nil, 0)
	if rp.status != 200 || bk.count() != 1 {
		t.Errorf("status %d after %d backend requests, want 200 after 1", rp.status, bk.count())
	}
	for _, n := range []string{"X-Accel-Redirect", "X-Accel-Buffering", "X-Accel-Expires", "X-Accel-Limit-Rate", "X-Accel-Charset"} {
		if v := rp.header.Get(n); v != "" {
			t.Errorf("%s reached the visitor: %q", n, v)
		}
	}
}

// splitWanted is what Apply does before a push: the rules checked, the table
// turned into dictionary entries.
func splitWanted(t *testing.T, tbl sdk.ProxyTable) (state, []string) {
	t.Helper()
	split, err := adapter.SplitRulesWith(tbl, features)
	if err != nil {
		t.Fatal(err)
	}
	w, ids, _, err := wanted(split.Table)
	if err != nil {
		t.Fatal(err)
	}
	return w, ids
}
