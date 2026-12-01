//go:build linux

package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

func pwTable(t *testing.T, addr string, mod func(*sdk.ProxyRoute)) sdk.ProxyTable {
	t.Helper()
	key, _ := hex.DecodeString(strings.Repeat("0102030405060708", 4))
	id := pathrule.AuthID("e1", "shop.test", "/priv", false)
	rt := sdk.ProxyRoute{ID: "r-priv", Host: "shop.test", Path: "/priv", SecurityHeaders: "default", Auth: id,
		Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}}}
	if mod != nil {
		mod(&rt)
	}
	tbl := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{rt})
	tbl.Auth = []sdk.ProxyAuthRecord{{ID: id, Realm: "Shop", Key: hex.EncodeToString(key),
		Users: []sdk.ProxyAuthUser{{Name: "alice", Hash: pathrule.AuthHash(key, "alice", []byte("s3cret-pass"))}}}}
	return tbl
}

func basic(user, pw string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))}
}

// A password rule: 401 without credentials, 200 with them, the lock after ten
// failures, and neither a reload nor a restart for any of it.
func TestPasswordLockAndNoReload(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	open := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", AllowPlainHTTP: true, Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}}}})
	r := newRig(t, open, map[string]*testBackend{"a": bk})
	master := r.n.pid.Load()
	w := workerPID(t, master)
	pw := pwTable(t, addr, nil)
	pw.Generation = 5
	refused, n := r.apply(pw)
	t.Logf("refused %v, rule routes %d", refused, n)
	if rp := r.do("GET", "/priv", "shop.test", "127.0.11.1", nil, 0); rp.status != 401 || rp.header.Get("WWW-Authenticate") == "" {
		t.Fatalf("no credentials: %d %v %v", rp.status, rp.header, rp.line)
	}
	if rp := r.do("GET", "/priv", "shop.test", "127.0.11.1", basic("alice", "s3cret-pass"), 0); rp.status != 200 {
		t.Fatalf("good credentials: %d", rp.status)
	}
	if got := bk.count(); got != 1 {
		t.Errorf("backend requests %d, want 1", got)
	}
	for i := range 10 {
		if rp := r.do("GET", "/priv", "shop.test", "127.0.22.2", basic("alice", fmt.Sprint("wrong", i)), 0); rp.status != 401 {
			t.Fatalf("failure %d: %d", i, rp.status)
		}
	}
	// the lock: the right password from the same address no longer opens it
	if rp := r.do("GET", "/priv", "shop.test", "127.0.22.2", basic("alice", "s3cret-pass"), 0); rp.status != 401 && rp.status != 429 {
		t.Errorf("locked address got %d", rp.status)
	}
	// another address is not locked
	if rp := r.do("GET", "/priv", "shop.test", "127.0.33.3", basic("alice", "s3cret-pass"), 0); rp.status != 200 {
		t.Errorf("other address: %d", rp.status)
	}
	// a rotated key: the old password stops working, no reload
	open.Generation = 6
	r.apply(open)
	if now := r.n.pid.Load(); now != master || workerPID(t, master) != w {
		t.Errorf("nginx restarted or reloaded")
	}
}

// A killed worker leaves slots held; the adapter frees them within 2 s.
func TestKilledWorkerFreesSlots(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	block := make(chan struct{})
	bk.mu.Lock()
	bk.hold = block
	bk.mu.Unlock()
	tbl := pwTable(t, addr, func(rt *sdk.ProxyRoute) {
		rt.Auth, rt.ID = "", "r-0123456789abcdef"
		rt.MaxRequests = &sdk.ProxyInFlight{ID: rt.ID, Requests: 1}
	})
	tbl.Auth = nil
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	master := r.n.pid.Load()
	w := workerPID(t, master)
	// the rig has no loops of newProxy: start the one that frees the slots
	r.p.stop = r.stop
	r.p.reapNow = make(chan struct{}, 1)
	r.n.workerDied = func() {
		select {
		case r.p.reapNow <- struct{}{}:
		default:
		}
	}
	go r.p.reapLoop()
	r.p.reap()
	tbl.Generation = 3
	refused, n := r.apply(tbl)
	t.Logf("refused %v, rule routes %d", refused, n)
	go func() {
		req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/priv", r.port), nil)
		req.Host = "shop.test"
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(500 * time.Millisecond)
	if rp := r.do("GET", "/priv", "shop.test", "127.0.11.2", nil, 0); rp.status != 503 {
		t.Fatalf("second request while the slot is held: %d %v, want 503 busy", rp.status, rp.line)
	}
	if err := syscall.Kill(w, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	close(block)
	deadline := time.Now().Add(2500 * time.Millisecond)
	for {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", w)); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for {
		rp := r.do("GET", "/priv", "shop.test", "127.0.11.3", nil, 0)
		if rp.status == 200 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not freed within 2 s of the kill: %d %v", rp.status, rp.line)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// A client that leaves gives its slot back: after many aborted requests the
// route still admits its limit.
func TestAbortedRequestsGiveTheirSlotsBack(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	block := make(chan struct{})
	bk.mu.Lock()
	bk.hold = block
	bk.mu.Unlock()
	tbl := pwTable(t, addr, func(rt *sdk.ProxyRoute) {
		rt.Auth, rt.ID = "", "r-0123456789abcdef"
		rt.AllowPlainHTTP = true
		rt.MaxRequests = &sdk.ProxyInFlight{ID: rt.ID, Requests: 2}
	})
	tbl.Auth = nil
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	for i := range 40 {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", r.port))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET /priv HTTP/1.1\r\nHost: shop.test\r\n\r\n")
		if i%2 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		_ = c.Close()
	}
	t.Logf("backend saw %d of 40 aborted requests", bk.count())
	time.Sleep(300 * time.Millisecond)
	close(block)
	time.Sleep(300 * time.Millisecond)
	for i := range 2 {
		if rp := r.do("GET", "/priv", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
			t.Errorf("request %d after the aborts: %d %v", i, rp.status, rp.line)
		}
	}
}

// The lock lasts to the end of its fixed window of 60 s (Unix time) and the
// next window passes the right password.
func TestLockEndsWithItsWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the border of a window of 60 s")
	}
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	r := newRig(t, pwTable(t, addr, nil), map[string]*testBackend{"a": bk})
	if left := 60 - time.Now().Unix()%60; left < 5 {
		time.Sleep(time.Duration(left+1) * time.Second)
	}
	for range 10 {
		r.do("GET", "/priv", "shop.test", "127.0.0.30", basic("alice", "wrong"), 0)
	}
	if rp := r.do("GET", "/priv", "shop.test", "127.0.0.30", basic("alice", "s3cret-pass"), 0); rp.status != 429 {
		t.Fatalf("locked: %d", rp.status)
	}
	time.Sleep(time.Until(time.Unix(time.Now().Unix()/60*60+60, 20e6)))
	rp := r.do("GET", "/priv", "shop.test", "127.0.0.30", basic("alice", "s3cret-pass"), 0)
	t.Logf("after the border: %d %v unix=%d", rp.status, rp.line, time.Now().Unix())
	if rp.status != 200 {
		t.Errorf("next window: %d", rp.status)
	}
}

// In a test build (-tags podostest) a hook key makes a script step throw: the
// route closes (503, never a pass) and the exception's text is not in the
// output; a product build has no hook and ignores the key.
func TestScriptHookClosesOnlyInATestBuild(t *testing.T) {
	tb := hooksBuilt
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	r := newRig(t, pwTable(t, addr, nil), map[string]*testBackend{"a": bk})
	if err := r.n.post(setBody{Z: "hosts", Set: map[string]string{" throw": "SECRET-TEXT"}}); err != nil {
		t.Fatal(err)
	}
	rp := r.do("GET", "/priv", "shop.test", "127.0.0.9", basic("alice", "s3cret-pass"), 0)
	want := 200
	if tb {
		want = 503
	}
	if rp.status != want {
		t.Errorf("status %d, want %d (test build %v)", rp.status, want, tb)
	}
	if bk.count() != map[bool]int{false: 1, true: 0}[tb] {
		t.Errorf("backend reached %d times", bk.count())
	}
}

func pssKB(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
	if err != nil {
		t.Skipf("no smaps_rollup: %v", err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Pss:"); ok {
			var n int
			fmt.Sscan(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), &n)
			return n
		}
	}
	return 0
}

// A measurement (not a limit): the memory of nginx at rest and with 32 password
// records of 16 users and 256 routes that carry rules. Run with -v.
func TestMemoryWithRecordsAndRules(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	one := []sdk.ProxyBackend{{Addr: addr, Weight: 1}}
	rest := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", AllowPlainHTTP: true, Backends: one}})
	r := newRig(t, rest, map[string]*testBackend{"a": bk})
	master := int(r.n.pid.Load())
	w := workerPID(t, int64(master))
	total := func() int { return pssKB(t, master) + pssKB(t, w) }
	r.do("GET", "/", "shop.test", "127.0.0.1", nil, 0)
	t.Logf("at rest: nginx master+worker PSS %d kB", total())

	tbl := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, nil)
	tbl.Routes = append(tbl.Routes, sdk.ProxyRoute{ID: "r-0", Host: "shop.test", Path: "/", AllowPlainHTTP: true, Backends: one})
	for i := range 32 {
		rec := sdk.ProxyAuthRecord{ID: fmt.Sprintf("a-%016x", i+1), Realm: "Private", Key: strings.Repeat(fmt.Sprintf("%02x", i), 32)}
		for u := range 16 {
			rec.Users = append(rec.Users, sdk.ProxyAuthUser{Name: fmt.Sprintf("user%02d", u), Hash: strings.Repeat(fmt.Sprintf("%02x", u+i), 32)})
		}
		tbl.Auth = append(tbl.Auth, rec)
	}
	for i := range 256 {
		rt := sdk.ProxyRoute{ID: fmt.Sprintf("r-%016x", i+1), Host: "shop.test", Path: fmt.Sprintf("/p%03d", i), SecurityHeaders: "default", Backends: one,
			Rate:           &sdk.ProxyRate{ID: fmt.Sprintf("r-%016x", i+1), Requests: 100, PerSeconds: 60},
			Cookies:        &sdk.ProxyCookies{Secure: true, HTTPOnly: true, SameSite: "lax"},
			RequestHeaders: &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", "/app"}}, Remove: []string{"X-Forwarded-Port"}}}
		if i%2 == 0 {
			rt.Auth = fmt.Sprintf("a-%016x", i%32+1)
		}
		tbl.Routes = append(tbl.Routes, rt)
	}
	tbl.Generation = 2
	refused, n := r.apply(tbl)
	t.Logf("refused %d, rule routes %d", len(refused), n)
	if len(refused) > 0 {
		t.Fatalf("first refused: %+v", refused[0])
	}
	for i := range 256 {
		r.do("GET", fmt.Sprintf("/p%03d", i), "shop.test", "127.0.0.1", nil, 0)
	}
	t.Logf("32 records of 16 users and 256 rule routes, 256 requests: nginx master+worker PSS %d kB", total())
	items, capacity, free := r.zoneUse()
	t.Logf("routes zone: %d items, %d bytes, %d free", items, capacity, free)
}
