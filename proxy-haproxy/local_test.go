//go:build linux

package proxyhaproxy_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// Plugin-local tests of round 15f-2 that the conformance suite does not hold:
// the process set and the reload counter across rule and password changes,
// stick-table churn past the size of st_busy (H6c), the fixed markers of a
// failing script, and the text kept out of every output. They run the real
// HAProxy through the same fake core as the conformance suite.

type lrig struct {
	t      *testing.T
	core   *sdktest.Core
	dir    string
	daemon *httptest.Server
	pid    int // the plugin
}

func newLRig(t *testing.T) *lrig {
	t.Helper()
	tg := target(t)
	core := sdktest.NewCore(t, sdktest.Options{Manifest: tg.Manifest})
	stop := tg.Start(t, core.Dir())
	t.Cleanup(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := core.WaitHello(ctx); err != nil {
		t.Fatal(err)
	}
	d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "daemon") }))
	t.Cleanup(d.Close)
	return &lrig{t: t, core: core, dir: core.Dir(), daemon: d}
}

func (g *lrig) table(auth []sdk.ProxyAuthRecord, routes ...sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		DaemonBackend: strings.TrimPrefix(g.daemon.URL, "http://"),
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts:  []sdk.ProxyHost{{Host: "l.test", TLS: "off", Guarded: true, StripBasic: true}},
		Routes: routes, Auth: auth,
		Policy:       sdk.ProxyPolicy{AllowedSources: []string{}},
		StripHeaders: []string{"forwarded", "x-forwarded-for", "x-real-ip"},
	}
}

func (g *lrig) apply(tbl sdk.ProxyTable) sdk.ProxyApplied {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sdk.ApplyDeadline+5*time.Second)
	defer cancel()
	out, err := g.core.ProxyApply(ctx, tbl)
	if err != nil {
		g.t.Fatalf("apply: %v", err)
	}
	return out
}

func (g *lrig) status() sdk.ProxyStatus {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := g.core.ProxyStatus(ctx)
	if err != nil {
		g.t.Fatalf("status: %v", err)
	}
	return st
}

func (g *lrig) get(path string, hdr ...string) (int, string) {
	g.t.Helper()
	return g.getWithin(20*time.Second, path, hdr...)
}

// getWithin is get with the client's own time limit, for a request that has to
// outlive a long step of a test.
func (g *lrig) getWithin(limit time.Duration, path string, hdr ...string) (int, string) {
	g.t.Helper()
	req, _ := http.NewRequest("GET", "http://"+g.core.HTTPAddr()+path, nil)
	req.Host = "l.test"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	c := &http.Client{Timeout: limit, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func backendOK(t *testing.T, name string, h http.HandlerFunc) (string, *atomic.Int64) {
	t.Helper()
	n := new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if h != nil {
			h(w, r)
			return
		}
		_, _ = io.WriteString(w, name)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), n
}

func route(id, path, addr string) sdk.ProxyRoute {
	return sdk.ProxyRoute{ID: id, Host: "l.test", Path: path, Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}},
		MaxBodyBytes: 32 << 20, ResponseTimeoutSeconds: 30, AllowPlainHTTP: true, SecurityHeaders: sdk.HeadersDefault}
}

func record(id, keyHex, user, password string) sdk.ProxyAuthRecord {
	key, _ := hex.DecodeString(keyHex)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(user + ":" + password))
	return sdk.ProxyAuthRecord{ID: id, Realm: "Private", Key: keyHex,
		Users: []sdk.ProxyAuthUser{{Name: user, Hash: hex.EncodeToString(m.Sum(nil))}}}
}

func basicOf(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// procs lists the processes below pid (children, grandchildren, ...).
func procs(t *testing.T, root int) []int {
	t.Helper()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		t.Skip("no /proc")
	}
	parent := map[int]int{}
	for _, e := range ents {
		p, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) > 1 {
			pp, _ := strconv.Atoi(f[1])
			parent[p] = pp
		}
	}
	var out []int
	for again := true; again; {
		again = false
		for p, pp := range parent {
			if (pp == root || slices.Contains(out, pp)) && !slices.Contains(out, p) {
				out = append(out, p)
				again = true
			}
		}
	}
	slices.Sort(out)
	return out
}

// pluginPID finds the adapter: the one process of this test's directory.
func (g *lrig) pluginPID() int {
	g.t.Helper()
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		p, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		env, err := os.ReadFile("/proc/" + e.Name() + "/environ")
		if err == nil && strings.Contains(string(env), "PODOS_PLUGIN_DIR="+g.dir+"\x00") {
			return p
		}
	}
	g.t.Fatal("the plugin process is not found")
	return 0
}

// TestLocalNoReloadForRuleOrPasswordChange: a change of a rule or a password is
// a map change on the runtime socket: no process is started, no reload counted.
// A change of a global limit does reload, and the counter shows it.
func TestLocalNoReloadForRuleOrPasswordChange(t *testing.T) {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rid := "a-0123456789abcdef"
	holdAddr, holdHits, releaseHold := holdBackend(t)
	mk := func(pw string, max int, rateN int) sdk.ProxyTable {
		r := route("r-pw", "/pw", addr)
		r.Auth = rid
		r.Rate = &sdk.ProxyRate{ID: "r-00000000000000aa", Requests: rateN, PerSeconds: 60}
		r.MaxRequests = &sdk.ProxyInFlight{ID: "r-00000000000000bb", Requests: max}
		r.Cookies = &sdk.ProxyCookies{Secure: true, HTTPOnly: true}
		r.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Script-Name", "/pw"}}}
		// the state a reload loses: a rate at 3 a minute, a held slot of max_requests 1
		rl := route("r-rl", "/rl", addr)
		rl.Rate = &sdk.ProxyRate{ID: "r-00000000000000cc", Requests: 3, PerSeconds: 60}
		hold := route("r-hold", "/hold", holdAddr)
		hold.MaxRequests = &sdk.ProxyInFlight{ID: "r-00000000000000dd", Requests: 1}
		return g.table([]sdk.ProxyAuthRecord{record(rid, key, "alice", pw)}, route("r-root", "/", addr), r, rl, hold)
	}
	waitWindow(t, 45) // the lock and the rate count live in one window of 60 s
	g.apply(mk("first-password", 5, 1000))
	if code, _ := g.get("/pw", "Authorization", basicOf("alice", "first-password")); code != 200 {
		t.Fatalf("the first password answers %d, want 200", code)
	}
	pid := g.pluginPID()
	before := procs(t, pid)
	if len(before) == 0 {
		t.Fatal("no HAProxy process below the plugin")
	}
	for i, step := range []struct {
		pw        string
		max, rate int
	}{{"second-password", 5, 1000}, {"third-password", 7, 900}, {"fourth-password", 2, 800}} {
		g.apply(mk(step.pw, step.max, step.rate))
		if code, _ := g.get("/pw", "Authorization", basicOf("alice", step.pw)); code != 200 {
			t.Fatalf("step %d: the new password answers %d, want 200", i, code)
		}
		if code, _ := g.get("/pw", "Authorization", basicOf("alice", "first-password")); code != 401 {
			t.Fatalf("step %d: the first password answers %d, want 401", i, code)
		}
		if after := procs(t, pid); !slices.Equal(after, before) {
			t.Fatalf("step %d: the processes changed from %v to %v: a rule or password change reloaded", i, before, after)
		}
		if n := g.status().ReloadsLastHour; n != 0 {
			t.Fatalf("step %d: reloads_last_hour is %d, want 0", i, n)
		}
	}
	// Build the state: a locked client, a rate at its limit, a slot held.
	const locked = "127.0.7.7"
	for i := 0; i < 10; i++ {
		g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "nope"))
	}
	if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "fourth-password")); code != 429 {
		t.Fatalf("before the reload the locked client answers %d, want 429", code)
	}
	for i := 0; i < 3; i++ {
		if code, _ := g.get("/rl"); code != 200 {
			t.Fatalf("rate request %d answers %d, want 200", i, code)
		}
	}
	if code, _ := g.get("/rl"); code != 429 {
		t.Fatalf("the fourth request of a rate of 3 answers %d, want 429", code)
	}
	held := make(chan int, 1)
	go func() { c, _ := g.get("/hold"); held <- c }()
	waitFor(t, 10*time.Second, "the slot to be held", func() bool { return holdHits.Load() == 1 })
	if code, body := g.get("/hold"); code != 503 || body != "service busy" {
		t.Fatalf("before the reload a second request of max_requests 1 answers %d %q, want 503 busy", code, body)
	}
	// a change of a global limit reloads: a new process set, one reload counted
	tbl := mk("fourth-password", 2, 800)
	tbl.Limits.HeaderBytes = 16384
	g.apply(tbl)
	if code, _ := g.get("/pw", "Authorization", basicOf("alice", "fourth-password")); code != 200 {
		t.Fatalf("after the reload the password answers %d, want 200", code)
	}
	waitFor(t, 30*time.Second, "one reload counted", func() bool { return g.status().ReloadsLastHour == 1 })
	// The stated behaviour (13.13): a reload starts a new process with empty
	// tables, so what the old one counted is lost: the lock, the rate count and
	// the in-flight count. The request that holds a slot goes on in the old one.
	if code, _ := g.getFrom(locked, "/pw", "Authorization", basicOf("alice", "fourth-password")); code != 200 {
		t.Errorf("after the reload the locked client's right password answers %d, want 200 (the lock is lost)", code)
	}
	if code, _ := g.get("/rl"); code != 200 {
		t.Errorf("after the reload the rate's next request answers %d, want 200 (the count is lost)", code)
	}
	secondHeld := make(chan int, 1)
	go func() { c, _ := g.get("/hold"); secondHeld <- c }()
	waitFor(t, 10*time.Second, "a second request to enter max_requests 1 after the reload", func() bool { return holdHits.Load() == 2 })
	select {
	case c := <-held:
		t.Fatalf("the first held request ended with %d before it was released", c)
	default:
	}
	releaseHold()
	for _, ch := range []chan int{held, secondHeld} {
		if c := <-ch; c != 200 {
			t.Errorf("a held request answered %d, want 200", c)
		}
	}
}

// runtime sends one command to the proxy's runtime socket (the test build's
// plugin directory is in its environment).
func (g *lrig) runtime(cmd string) string {
	env, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", g.pluginPID()))
	if err != nil {
		return err.Error()
	}
	dir := ""
	for _, kv := range strings.Split(string(env), "\x00") {
		if v, ok := strings.CutPrefix(kv, "PODOS_PROXY_DIR="); ok {
			dir = v
		}
	}
	c, err := net.Dial("unix", dir+"/rt.sock")
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, cmd+"\n")
	b, _ := io.ReadAll(c)
	return string(b)
}

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// busyTableSize is the size of st_busy (limits_conf.go): 64 environments of 256
// limited routes.
const busyTableSize = 16384

// TestLocalBusyChurnKeepsTheLimit (H6c): more than the size of st_busy of other
// limits pass through it while one request holds the slot of its own; the
// limit of the held one is still in force afterwards (an entry in use is never
// purged), and every request under the size is answered by its route (a false
// "busy" there is a finding, qa S1).
func TestLocalBusyChurnKeepsTheLimit(t *testing.T) {
	g := newLRig(t)
	slow, slowHits, release := holdBackend(t)
	fast, _ := backendOK(t, "fast", nil)
	held := route("r-held", "/held", slow)
	held.MaxRequests = &sdk.ProxyInFlight{ID: "r-0000000000000001", Requests: 1}
	// The held request must outlive the churn (40 s and more on a slow server):
	// neither the route's response timeout (30 s by default here) nor the test
	// client's own limit (20 s) may end it, or the slot is free for a good reason
	// (finding 38 was this test's own clock, not a lost limit).
	held.ResponseTimeoutSeconds = 300
	build := func(round int) sdk.ProxyTable {
		rs := []sdk.ProxyRoute{route("r-root", "/", fast), held}
		for i := 0; i < 256; i++ {
			r := route(fmt.Sprintf("r-c%d-%d", round, i), fmt.Sprintf("/c%d/%d", round, i), fast)
			r.MaxRequests = &sdk.ProxyInFlight{ID: fmt.Sprintf("r-%016x", 0x1000000+round*256+i), Requests: 1}
			rs = append(rs, r)
		}
		return g.table(nil, rs...)
	}
	g.apply(build(0))
	done := make(chan int, 1)
	go func() { c, _ := g.getWithin(5*time.Minute, "/held"); done <- c }()
	waitFor(t, 10*time.Second, "the held request to be in", func() bool {
		return slowHits.Load() == 1
	})
	if code, body := g.get("/held"); code != 503 || body != "service busy" {
		t.Fatalf("with the slot held the limit answers %d %q, want 503 busy", code, body)
	}
	fullBusy := 0
	const rounds = busyTableSize/256 + 2 // past the size
	for round := 0; round < rounds; round++ {
		if round > 0 {
			g.apply(build(round))
		}
		for i := 0; i < 256; i++ {
			code, body := g.get(fmt.Sprintf("/c%d/%d", round, i))
			switch {
			case code == 200:
			case code == 503 && body == "service busy" && round*256+i >= busyTableSize:
				// Past the size a full table that cannot make room is the closed answer
				// (zones_full in the status); never below the size, never open.
				fullBusy++
			default:
				t.Fatalf("round %d route %d answers %d %q, want 200", round, i, code, body)
			}
		}
	}
	t.Logf("%d of %d churn requests past the size were answered busy; %s", fullBusy, rounds*256-busyTableSize,
		head(g.runtime("show table st_busy data.gpc0 gt 999999999999"), 1))
	if code, body := g.get("/held"); code != 503 || body != "service busy" {
		t.Fatalf("after the churn the held limit answers %d %q, want 503 busy", code, body)
	}
	release()
	if c := <-done; c != 200 {
		t.Fatalf("the held request answered %d, want 200", c)
	}
	waitFor(t, 10*time.Second, "the slot to be free", func() bool { code, _ := g.get("/held"); return code == 200 })
}

// TestLocalScriptFailureMarkersAndSecrets: a script that throws is a 503, the
// plugin logs the fixed marker and counts it in the status; nothing of the
// password, the user name, the key, the hash or the Authorization value reaches
// stderr, an access line, refused or the status.
func TestLocalScriptFailureMarkersAndSecrets(t *testing.T) {
	needHooks(t) // a throwing script is a hook of the test build
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	const user, pw = "zebediah", "correct-horse-battery-staple-7"
	rec := record("a-fedcba9876543210", key, user, pw)
	pwr := route("r-pw", "/pw", addr)
	pwr.Auth = rec.ID
	pwr.Cookies = &sdk.ProxyCookies{Secure: true}
	out := g.apply(g.table([]sdk.ProxyAuthRecord{rec}, route("r-root", "/", addr), pwr))
	right, wrong := basicOf(user, pw), basicOf(user, "wrong-"+pw)
	for i := 0; i < 3; i++ {
		if code, _ := g.get("/pw", "Authorization", wrong); code != 401 {
			t.Fatalf("a wrong password answers %d, want 401", code)
		}
	}
	if code, _ := g.get("/pw", "Authorization", right); code != 200 {
		t.Fatalf("the right password answers %d, want 200", code)
	}
	throw := "boom-" + pw + "-" + key[:20]
	ctl := control{g.dir}
	ctl.ThrowInScripts(true, throw)
	for i := 0; i < 2; i++ {
		if code, _ := g.get("/pw", "Authorization", right); code != 503 {
			t.Errorf("a failing script answers %d, want 503", code)
		}
	}
	ctl.ThrowInScripts(false, "")
	if code, _ := g.get("/pw", "Authorization", right); code != 200 {
		t.Errorf("after the failure the right password answers %d, want 200", code)
	}
	st := g.status()
	if st.ScriptFailures < 2 {
		t.Errorf("script_failures is %d, want at least 2", st.ScriptFailures)
	}
	waitFor(t, 10*time.Second, "the marker", func() bool { return strings.Contains(ctl.Stderr(), "podos-lua-fail") })
	lines, _ := json.Marshal(g.core.ProxyLines("r-pw"))
	applied, _ := json.Marshal(out)
	stj, _ := json.Marshal(st)
	hash := rec.Users[0].Hash
	wire := []string{pw, user, key, hash, strings.TrimPrefix(right, "Basic "), strings.TrimPrefix(wrong, "Basic "), throw}
	for name, text := range map[string]string{"stderr": ctl.Stderr(), "access lines": string(lines), "apply answer": string(applied), "status": string(stj)} {
		for _, n := range wire {
			if strings.Contains(text, n) {
				t.Errorf("%s holds a secret or the thrown text (%d bytes of it)", name, len(n))
			}
		}
	}
}

func head(s string, n int) string {
	l := strings.SplitN(s, "\n", n+1)
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// inUse counts the entries a live stream holds and shows the first of them.
func inUse(table string) string {
	n, first := 0, ""
	for _, l := range strings.Split(table, "\n") {
		if strings.Contains(l, " use=") && !strings.Contains(l, " use=0 ") {
			if n == 0 {
				first = l
			}
			n++
		}
	}
	return fmt.Sprintf("entries in use: %d, first: %s; %s", n, first, strings.SplitN(table, "\n", 2)[0])
}

// TestHoldRules keeps the proxy up with 32 auth records of 16 users and 256
// routes that all carry rules (a password on half, a rate, max_requests, cookie
// flags, a request header), after a request through each, for a measurement of
// the memory: PODOS_HOLD_READY and PODOS_HOLD_STOP name the marker files.
func TestHoldRules(t *testing.T) {
	ready, stop := os.Getenv("PODOS_HOLD_READY"), os.Getenv("PODOS_HOLD_STOP")
	if ready == "" {
		t.Skip("PODOS_HOLD_READY is not set")
	}
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	var recs []sdk.ProxyAuthRecord
	for i := 0; i < 32; i++ {
		id := fmt.Sprintf("a-%016x", i+1)
		rec := record(id, key, "user00", "password-0")
		rec.Users = nil
		for u := 0; u < 16; u++ {
			name := fmt.Sprintf("user%02d", u)
			rec.Users = append(rec.Users, record(id, key, name, fmt.Sprintf("password-%02d-%02d", i, u)).Users[0])
		}
		recs = append(recs, rec)
	}
	var rs []sdk.ProxyRoute
	for i := 0; i < 256; i++ {
		r := route(fmt.Sprintf("r-h%d", i), fmt.Sprintf("/h%d", i), addr)
		if i%2 == 0 {
			r.Auth = recs[i/8%32].ID
		}
		r.Rate = &sdk.ProxyRate{ID: fmt.Sprintf("r-%016x", i+1), Requests: 1000, PerSeconds: 60}
		r.MaxRequests = &sdk.ProxyInFlight{ID: fmt.Sprintf("r-%016x", 0x100000+i), Requests: 50}
		r.Cookies = &sdk.ProxyCookies{Secure: true, HTTPOnly: true}
		r.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Script-Name", fmt.Sprintf("/h%d", i)}}}
		rs = append(rs, r)
	}
	out := g.apply(g.table(recs, rs...))
	if len(out.Refused) != 0 {
		t.Fatalf("refused: %+v", out.Refused[:1])
	}
	for i := 0; i < 256; i++ {
		var hdr []string
		if i%2 == 0 {
			hdr = []string{"Authorization", basicOf("user03", fmt.Sprintf("password-%02d-03", i/8%32))}
		}
		if code, _ := g.get(fmt.Sprintf("/h%d", i), hdr...); code != 200 {
			t.Fatalf("route %d answers %d", i, code)
		}
	}
	time.Sleep(10 * time.Second)
	if err := os.WriteFile(ready, []byte("ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(300 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if _, err := os.Stat(stop); err == nil {
			break
		}
	}
	st := g.status()
	t.Logf("lua stats: script_failures=%d", st.ScriptFailures)
}
