package sdktest

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The runner additions of round 15f-2 (repeat, peers with IPv6 source
// addresses, windows, backend answer headers, upstream headers, concurrent and
// abort helpers) and the one interface a plugin implements for the cases that
// need a test build.

// ProxyTestControl is the interface of a TEST BUILD of a proxy plugin: what the
// cases that need a failure on demand call (ProxyTarget.Control returns it for
// the plugin that Start started with the same dir). A plugin implements it
// behind a flag that only a test build has (an environment variable the
// conformance test sets, a file in the plugin directory): a production build
// has none of it. Every method may be called from any goroutine.
type ProxyTestControl interface {
	// FailNextAuthWrite makes the plugin's next write of auth records fail: the
	// next apply that carries auth records behaves as if every record's write
	// failed (the records are deleted, the routes naming them are closed, and
	// apply answers them in refused with sdk.ProxyRefusedAuthNotWritten). The
	// apply after that writes normally. Needed by rules2_auth_write_fails.
	FailNextAuthWrite()
	// LoseCounters(true) makes the plugin unable to write or track the
	// requests-in-flight counters (a full zone, a counter not tracked) until
	// LoseCounters(false). Needed by rules2_in_flight_lost.
	LoseCounters(on bool)
	// ThrowInScripts(true, text) makes every new script step (password, rate,
	// requests in flight, request headers, cookie flags and cache rule) throw
	// an exception whose text is text, until ThrowInScripts(false, ""). The
	// plugin must log the fixed marker of the step only ("podos-js-fail <step>",
	// "podos-lua-fail <step>"), never text. Needed by
	// rules2_script_failure_closes.
	ThrowInScripts(on bool, text string)
	// Stderr returns everything the plugin and the proxy it controls have
	// written to stderr since Start. Needed by the cases that search it.
	Stderr() string
}

func (f *pfx) control() ProxyTestControl {
	f.t.Helper()
	// A product build has no fault hooks: the case cannot run, which is no
	// failure of the plugin. CI runs these cases once against a test build
	// (-tags podostest), so a plugin that lost its hooks is caught there.
	if f.ctlFn == nil {
		f.t.Skip("this case needs the fault hooks of a test build (-tags podostest); ProxyTarget.Control is not set")
	}
	c := f.ctlFn(f.core.Dir())
	if c == nil {
		f.t.Skip("this case needs the fault hooks of a test build (-tags podostest); the plugin under test is a product build and has none")
	}
	return c
}

// --- peers ---

// peerPrefix is the range of IPv6 source addresses of the peers the cases use
// (documentation addresses, RFC 3849). On Linux a "local" route for it makes
// every address of it bindable and answerable on the loopback: the runner adds
// it once, which needs root (a test server or the Mac's VM does).
var (
	peerRouteOnce sync.Once
	peerRouteErr  error
)

func ensurePeerRoute(a netip.Addr) error {
	if is6to4(a) {
		return ensure6to4Route()
	}
	if !netip.MustParsePrefix("2001:db8::/32").Contains(a) {
		return nil // ::1 and the like
	}
	peerRouteOnce.Do(func() {
		if runtime.GOOS != "linux" {
			peerRouteErr = fmt.Errorf("%w: IPv6 source addresses of 2001:db8::/32 need Linux (a local route on lo)", errPeerUnusable)
			return
		}
		// A runner prepared by its owner (the route and the sysctl set before
		// the tests, as the CI job does) needs no root here.
		if canBindPeer() {
			return
		}
		out, err := exec.Command("ip", "-6", "route", "replace", "local", "2001:db8::/32", "dev", "lo").CombinedOutput()
		if err != nil {
			peerRouteErr = fmt.Errorf("%w: cannot add the local route 2001:db8::/32 on lo (run as root): %v %s", errPeerUnusable, err, strings.TrimSpace(string(out)))
			return
		}
		if !canBindPeer() {
			// Kernel 6.8 (found on a test server) refuses to bind an address that
			// is only reached by a local route unless ip_nonlocal_bind is on.
			peerRouteErr = fmt.Errorf("%w: cannot bind a source address of 2001:db8::/32 although the route is set; run: sysctl -w net.ipv6.ip_nonlocal_bind=1 (as root)", errPeerUnusable)
		}
	})
	return peerRouteErr
}

// canBindPeer reports whether a connection from an address of the peer range
// to the IPv6 loopback works here: it is bound (the route, and on some kernels
// ip_nonlocal_bind) and the answer finds its way back.
func canBindPeer() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1")}}
	c, err := d.Dial("tcp6", l.Addr().String())
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// --- windows ---

// align waits for the start of the next counter window when less than the
// vector's AlignRoom is left of the current one: a window border inside a
// vector would reset a counter the vector counts (design 5, fixed windows
// aligned to Unix time). It logs the wait.
func (rr *rulesRun) align(q ruleVec) {
	if q.AlignPer <= 0 {
		return
	}
	alignWindow(rr.t, q.AlignPer, q.AlignRoom)
}

func alignWindow(t testing.TB, per int, room time.Duration) {
	t.Helper()
	p := time.Duration(per) * time.Second
	now := time.Now()
	left := p - time.Duration(now.UnixNano())%p
	// a room of a whole window or more means: the next window, whatever is left
	if left >= room && room < p {
		return
	}
	t.Logf("window border: waiting %s for the next window of %d s", left.Round(time.Millisecond), per)
	time.Sleep(left + 20*time.Millisecond)
}

// --- checks of a vector ---

func (rr *rulesRun) setBackendHeaders(q ruleVec) {
	l := q.Want.Backend
	if l == "" || l == "daemon" || (len(q.BackendHeaders) == 0 && q.HoldMS == 0) {
		return
	}
	rr.bk.get(l)
	rr.bk.mu.Lock()
	defer rr.bk.mu.Unlock()
	h := http.Header{}
	for k, v := range q.BackendHeaders {
		h[textproto.CanonicalMIMEHeaderKey(k)] = slices.Clone(v)
	}
	rr.bk.reply[l] = h
	rr.bk.hold[l] = time.Duration(q.HoldMS) * time.Millisecond
}

func (rr *rulesRun) clearBackendHeaders(q ruleVec) {
	l := q.Want.Backend
	rr.bk.mu.Lock()
	delete(rr.bk.reply, l)
	delete(rr.bk.hold, l)
	rr.bk.mu.Unlock()
}

func checkUpstreamHeaders(t *testing.T, name string, got http.Header, w pathrule.VectorWant) {
	t.Helper()
	for k, v := range w.UpstreamHeaders {
		if g := got.Values(k); len(g) != 1 || g[0] != v {
			t.Errorf("%s: the backend saw request header %s %q, want %q", name, k, g, v)
		}
	}
	for _, k := range w.AbsentUpstream {
		if g := got.Values(k); len(g) > 0 {
			t.Errorf("%s: the backend saw request header %s (%d value(s)), want none", name, k, len(g))
		}
	}
}

func checkSetCookie(t *testing.T, name string, got http.Header, w pathrule.VectorWant) {
	t.Helper()
	if w.SetCookie == nil {
		return
	}
	if g := got.Values("Set-Cookie"); !slices.Equal(g, w.SetCookie) {
		t.Errorf("%s: Set-Cookie lines %q, want %q", name, clipAll(g), clipAll(w.SetCookie))
	}
}

func clipAll(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		if len(s) > 120 {
			s = fmt.Sprintf("%s...(%d bytes)", s[:120], len(s))
		}
		out[i] = s
	}
	return out
}

// --- vector builders of round 15f-2 ---

// rep sends the request n times: the last answer is compared, the n-1 earlier
// ones are only counted. prior is how many of the earlier ones reach backend
// letter l (the rate cases).
func (v ruleVec) rep(n int, l string, prior int) ruleVec {
	v.Repeat, v.PriorBackend, v.PriorHits = n, l, prior
	return v
}

// win aligns the vector to a counter window of per seconds with room left.
func (v ruleVec) win(per int, room time.Duration) ruleVec {
	v.AlignPer, v.AlignRoom = per, room
	return v
}

func (v ruleVec) after(f func(t *testing.T, resp *http.Response, body []byte)) ruleVec {
	v.After = f
	return v
}

func (v ruleVec) backendHeaders(kv ...string) ruleVec {
	h := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		h[kv[i]] = append(h[kv[i]], kv[i+1])
	}
	v.BackendHeaders = h
	return v
}

func (v ruleVec) hold(ms int) ruleVec { v.HoldMS = ms; return v }

func (v ruleVec) want(f func(w *pathrule.VectorWant)) ruleVec { f(&v.Want); return v }

// bodyIs checks the answer's body text.
func bodyIs(want string) func(*testing.T, *http.Response, []byte) {
	return func(t *testing.T, _ *http.Response, body []byte) {
		t.Helper()
		if string(body) != want {
			t.Errorf("body %q, want %q", clipBody(body), want)
		}
	}
}

// retryIn checks Retry-After: a whole number of seconds from lo to hi, and the
// body text.
func retryIn(lo, hi int, body string) func(*testing.T, *http.Response, []byte) {
	return func(t *testing.T, resp *http.Response, b []byte) {
		t.Helper()
		var n int
		if v := resp.Header.Get("Retry-After"); sscan(v, &n) != 1 || n < lo || n > hi || fmt.Sprint(n) != v {
			t.Errorf("Retry-After %q, want a whole number from %d to %d", v, lo, hi)
		}
		if string(b) != body {
			t.Errorf("body %q, want %q", clipBody(b), body)
		}
	}
}

// --- test passwords ---

// authFix is an auth record with its users and their test passwords, made in
// the test: the key and the passwords are random, obvious test strings.
type authFix struct {
	id, realm string
	key       []byte
	names     []string // sorted
	pw        map[string]string
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func newAuthFix(path string, users ...string) authFix {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	suffix := randHex(4)
	a := authFix{realm: "Private", key: key, pw: map[string]string{}}
	for _, u := range users {
		name := u + "-" + suffix
		a.names = append(a.names, name)
		a.pw[name] = "test-password-" + suffix + "-" + u
	}
	sort.Strings(a.names)
	a.id = pathrule.AuthID("e-test-"+suffix, "web", path, false)
	return a
}

// user is the n-th user's name (in the order given to newAuthFix, which is the
// order of names only when they sort alike: use the name from this).
func (a authFix) user(i int) string { return a.names[i] }

func (a authFix) record() sdk.ProxyAuthRecord {
	r := sdk.ProxyAuthRecord{ID: a.id, Realm: a.realm, Key: hex.EncodeToString(a.key), Users: []sdk.ProxyAuthUser{}}
	for _, n := range a.names {
		r.Users = append(r.Users, sdk.ProxyAuthUser{Name: n, Hash: pathrule.AuthHash(a.key, n, []byte(a.pw[n]))})
	}
	return r
}

// rotated is the same record with a new key and a new password for every user.
func (a authFix) rotated() authFix {
	b := authFix{id: a.id, realm: a.realm, key: make([]byte, 32), names: a.names, pw: map[string]string{}}
	if _, err := rand.Read(b.key); err != nil {
		panic(err)
	}
	s := randHex(4)
	for n := range a.pw {
		b.pw[n] = "test-password-" + s + "-rotated"
	}
	return b
}

func basic(user, pw string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
}

func (a authFix) auth(user string) string  { return basic(user, a.pw[user]) }
func (a authFix) wrong(user string) string { return basic(user, a.pw[user]+"-wrong") }

// needles are the secret strings of the record: the key, every hash, every
// password, every user name and every Authorization value the cases send.
func (a authFix) needles() []string {
	out := []string{hex.EncodeToString(a.key)}
	for _, n := range a.names {
		out = append(out, n, a.pw[n], pathrule.AuthHash(a.key, n, []byte(a.pw[n])),
			a.auth(n), strings.TrimPrefix(a.auth(n), "Basic "), a.wrong(n), strings.TrimPrefix(a.wrong(n), "Basic "))
	}
	return out
}

// --- tables of the password cases ---

const pwHost = "pw.example.test"

// pwTable is a table of one TLS host that redirects port 80, is guarded and
// strips Basic (as the core sends a host with a password), with these records
// and routes.
func pwTable(recs []authFix, routes func(bk *ruleBackends) []sdk.ProxyRoute) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := f.tlsHost(pwHost, true, false)
		h.Guarded, h.StripBasic = true, true
		tbl := f.table([]sdk.ProxyHost{h}, routes(bk)...)
		for _, a := range recs {
			tbl.Auth = append(tbl.Auth, a.record())
		}
		return tbl
	}
}

// withAuth makes the route ask for the record's password; the core sends no
// plain HTTP on such a route.
func withAuth(r sdk.ProxyRoute, a authFix) sdk.ProxyRoute {
	r.Auth, r.AllowPlainHTTP = a.id, false
	return r
}

func withRate(r sdk.ProxyRoute, id string, n, per int) sdk.ProxyRoute {
	r.Rate = &sdk.ProxyRate{ID: id, Requests: n, PerSeconds: per}
	return r
}

func withMax(r sdk.ProxyRoute, id string, n int) sdk.ProxyRoute {
	r.MaxRequests = &sdk.ProxyInFlight{ID: id, Requests: n}
	return r
}

// rid is a well-formed route id ("r-" and 16 hex digits) from a label.
func rid(label string) string {
	return "r-" + pathrule.AuthID("", label, "", false)[2:]
}

// --- wants ---

func w401(route string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: 401, Route: route, Reason: sdk.ReasonPassword,
		Headers:        map[string]string{"www-authenticate": `Basic realm="Private", charset="UTF-8"`, "cache-control": "no-store"},
		AbsentUpstream: []string{"authorization"}}
}

func w429(route, reason string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: 429, Route: route, Reason: reason,
		Headers:        map[string]string{"cache-control": "no-store"},
		AbsentUpstream: []string{"authorization"}}
}

func w503busy(route string) pathrule.VectorWant {
	return pathrule.VectorWant{Status: 503, Route: route, Reason: sdk.ReasonBusy, Absent: []string{"Retry-After"}}
}

func okAuth(route, backend, upstream string) pathrule.VectorWant {
	w := served(route, backend, upstream)
	w.AbsentUpstream = []string{"authorization"}
	return w
}

// --- ad hoc requests of the Go cases ---

// r2 is the fixture of a Go case: a rulesRun used for its exchange, the apply
// that keeps the answers, and the access lines.
type r2 struct {
	t       *testing.T
	f       *pfx
	bk      *ruleBackends
	rr      *rulesRun
	applied []sdk.ProxyApplied
}

func newR2(t *testing.T, f *pfx, features ...string) *r2 {
	t.Helper()
	f.needFeatures(t, features...)
	bk := newRuleBackends(t)
	return &r2{t: t, f: f, bk: bk, rr: &rulesRun{name: "go", t: t, f: f, bk: bk, expect: map[string][]expectLine{}}}
}

// apply sends the table and returns the answer (it fails the case on an error).
func (r *r2) apply(tbl sdk.ProxyTable) sdk.ProxyApplied {
	r.t.Helper()
	ctx, cancel := context30()
	defer cancel()
	out, err := r.f.core.ProxyApply(ctx, tbl)
	if err != nil {
		r.t.Fatalf("apply failed: %v", err)
	}
	if !r.f.served {
		r.f.waitServing()
		r.f.served = true
	}
	r.applied = append(r.applied, out)
	return out
}

func (r *r2) table(build ruleTable) sdk.ProxyTable { return build(r.f, r.bk) }

// got is an answer.
type got struct {
	status int
	h      http.Header
	body   string
}

// send makes one request as the vector says and returns the answer (a peer the
// system cannot use skips the case).
func (r *r2) send(q ruleVec) got {
	r.t.Helper()
	resp, body, err := r.rr.exchange(r.t, q)
	if err != nil {
		if errors.Is(err, errPeerUnusable) {
			r.t.Skip(err.Error())
		}
		r.t.Fatalf("%s %s: %v", q.Method, q.Raw, err)
	}
	return got{resp.StatusCode, resp.Header, string(body)}
}

func (r *r2) get(scheme, host, raw string, peer string, hdr ...string) got {
	r.t.Helper()
	return r.send(rq("", "", scheme, host, raw, pathrule.VectorWant{}).peer(peer).hdr(hdr...))
}

// lines are the access lines of a route that have a request (not the gauge or
// counter lines).
func (r *r2) lines(id string) []sdk.ProxyLine {
	var out []sdk.ProxyLine
	for _, l := range r.f.core.ProxyLines(id) {
		if l.Method != "" {
			out = append(out, l)
		}
	}
	return out
}

// waitLines waits until the route has n request lines and returns them.
func (r *r2) waitLines(id string, n int) []sdk.ProxyLine {
	r.t.Helper()
	var l []sdk.ProxyLine
	waitUntil(r.t, 10*time.Second, fmt.Sprintf("%d request lines of route %s", n, id), func() bool {
		l = r.lines(id)
		return len(l) >= n
	})
	return l
}

// fire sends the requests at once (one goroutine each) and returns the
// answers in the order of the requests. A failed exchange is a status 0.
func (r *r2) fire(qs ...ruleVec) []got {
	out := make([]got, len(qs))
	var wg sync.WaitGroup
	for i, q := range qs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, body, err := r.rr.exchange(r.t, q)
			if err != nil {
				return
			}
			out[i] = got{resp.StatusCode, resp.Header, string(body)}
		}()
	}
	wg.Wait()
	return out
}

// waitBackend waits until backend letter l has got n requests in all.
func (r *r2) waitBackend(l string, n int) {
	r.t.Helper()
	waitUntil(r.t, 10*time.Second, fmt.Sprintf("backend %s to get %d requests", l, n), func() bool { return r.bk.count(l) >= n })
}

func statuses(gs []got) []int {
	out := make([]int, len(gs))
	for i, g := range gs {
		out[i] = g.status
	}
	sort.Ints(out)
	return out
}

// --- aborts ---

// abortKinds are the ways a client leaves a request that holds a slot.
var abortKinds = []string{"close", "h2_reset", "body_leave", "websocket_close"}

// abort starts one request that the backend holds and makes the client leave
// it the way the kind says. host is a host of the table, path the route's.
// The plain kinds use port 80 (the route's host must serve it: tls off), the
// h2 kind HTTPS.
func (r *r2) abort(kind, host, path string) {
	switch kind {
	case "close":
		c, err := r.f.dialRaw(false, "")
		if err != nil {
			return
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
		_ = c.Close()
	case "body_leave":
		c, err := r.f.dialRaw(false, "")
		if err != nil {
			return
		}
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 100000\r\n\r\n%s", path, host, strings.Repeat("x", 100))
		time.Sleep(20 * time.Millisecond) // the proxy has the head and the backend is asked
		_ = c.Close()
	case "websocket_close":
		c, err := r.f.dialRaw(false, "")
		if err != nil {
			return
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", path, host)
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = bufio.NewReader(c).ReadString('\n') // the status line: the slot is held
		_ = c.Close()
	case "h2_reset":
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+path, nil)
		if resp, err := r.f.client(true).Do(req); err == nil { // the cancel after the head is a RST_STREAM
			_ = resp.Body.Close()
		}
	}
}

// slotsFree reports whether n requests at once are all admitted (200) by the
// route at path of a plain host whose backend holds each for hold.
func (r *r2) slotsFree(host, path string, n int) bool {
	qs := make([]ruleVec, n)
	for i := range qs {
		qs[i] = rq("", "", "http", host, path, pathrule.VectorWant{})
	}
	for _, g := range r.fire(qs...) {
		if g.status != 200 {
			return false
		}
	}
	return true
}

var _ = io.Discard
var _ net.Conn

func sscan(v string, n *int) int {
	c, _ := fmt.Sscanf(v, "%d", n)
	return c
}

// countedReason is the reason of the request's line: a 401 whose request sent
// a Basic value is a counted failure (password_wrong); the bare 401 and the
// lock's 429 keep password.
func countedReason(q ruleVec, w pathrule.VectorWant) string {
	if w.Status == 401 && w.Reason == sdk.ReasonPassword {
		for k, v := range q.Headers {
			if strings.EqualFold(k, "Authorization") && pathrule.IsBasic(v) {
				return sdk.ReasonPasswordWrong
			}
		}
	}
	return w.Reason
}
