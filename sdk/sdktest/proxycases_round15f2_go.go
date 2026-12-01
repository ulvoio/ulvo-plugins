package sdktest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The Go cases of group rules2: the ones that are not a row of requests.

const plainPW = "plain.example.test"

// plainPWTable is a table of one plain host (no TLS: quick, and a password is
// allowed on it) that strips Basic and is guarded, with these records.
func plainPWTable(recs []authFix, routes func(bk *ruleBackends) []sdk.ProxyRoute) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := plainHost(plainPW)
		h.Guarded, h.StripBasic = true, true
		tbl := f.table([]sdk.ProxyHost{h}, routes(bk)...)
		for _, a := range recs {
			tbl.Auth = append(tbl.Auth, a.record())
		}
		return tbl
	}
}

func plainAuth(r sdk.ProxyRoute, a authFix) sdk.ProxyRoute { r.Auth = a.id; return r }

// --- rules2_password: the file's vectors, and the fixed texts ---

func caseRules2Password(t *testing.T, f *pfx) {
	f.needFeatures(t, "password")
	rr := runRuleGroup(t, f, mustRuleGroup(t, "rules2_password"))
	if t.Failed() {
		return
	}
	q := rq("password/body", "password_root", "https", "a.example.test", "/admin", pathrule.VectorWant{})
	resp, body, err := rr.exchange(t, q)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 401 || string(body) != "401 Unauthorized" {
		t.Errorf("no credentials: %d %q, want 401 with the body %q", resp.StatusCode, clipBody(body), "401 Unauthorized")
	}
}

// --- rules2_password_timing ---

// caseRules2PasswordTiming: the mean time of a wrong password for a known user
// and for an unknown user differ by under 10 microseconds over 2,000 tries
// each (the slowest 1 % of each dropped: a pause of the machine is no
// difference of the proxy). Statistical: local only, skipped under -short; it
// needs Linux for the source addresses (a client is locked after 10 failures,
// so each peer makes 8).
//
// What the bound can catch: a plugin that skips the keyed hash for an unknown
// user (tens of microseconds). It cannot catch a difference of a few
// microseconds, such as a comparison loop whose length follows the name sent
// (the njs plugin had one, about 2.5 us); that is for the plugin's own unit
// test, which counts the hash calls and fixes the loop lengths
// (TestNJSPasswordCheckDoesOneHashPerCredential in proxy-nginx).
func caseRules2PasswordTiming(t *testing.T, f *pfx) {
	if testing.Short() {
		t.Skip("rules2_password_timing is statistical and runs locally only (skipped under -short)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("rules2_password_timing needs Linux: one source address per 8 tries (127.0.0.0/8)")
	}
	r := newR2(t, f, "password")
	fx := newAuthFix("/t", "alice")
	known, unknown := fx.user(0), "nobody-"+randHex(4)
	pw := fx.pw[known] + "-wrong"
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{plainAuth(bk.route("r-t", plainPW, "/t", "a"), fx)}
	})))
	const per, peers = 4, 500 // 4 known and 4 unknown per peer: 2,000 of each
	var knownT, unknownT []time.Duration
	for i := 0; i < peers; i++ {
		peer := fmt.Sprintf("127.%d.%d.%d", 2+i/(250*250), (i/250)%250, 1+i%250)
		if err := timingPeer(r, peer, known, unknown, pw, i%2 == 0, per, &knownT, &unknownT); err != nil {
			t.Fatal(err)
		}
	}
	mk, mu := trimmedMean(knownT), trimmedMean(unknownT)
	diff := mk - mu
	if diff < 0 {
		diff = -diff
	}
	t.Logf("wrong password, mean over %d tries each: known user %s, unknown user %s, difference %s", len(knownT), mk, mu, diff)
	if diff >= 10*time.Microsecond {
		t.Errorf("the mean time of a wrong password differs by %s between a known and an unknown user (want under 10us): the check does different work", diff)
	}
}

func timingPeer(r *r2, peer, known, unknown, pw string, knownFirst bool, per int, kt, ut *[]time.Duration) error {
	q := rq("", "", "http", plainPW, "/t", pathrule.VectorWant{}).peer(peer)
	conn, err := r.rr.dial(q)
	if err != nil {
		return err
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	for i := 0; i < 2*per; i++ {
		isKnown := (i%2 == 0) == knownFirst
		user := unknown
		if isKnown {
			user = known
		}
		req := fmt.Sprintf("GET /t HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\n\r\n", plainPW, basic(user, pw))
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		start := time.Now()
		if _, err := io.WriteString(conn, req); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		d := time.Since(start)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			return fmt.Errorf("a wrong password answered %d, want 401", resp.StatusCode)
		}
		if isKnown {
			*kt = append(*kt, d)
		} else {
			*ut = append(*ut, d)
		}
	}
	return nil
}

func trimmedMean(l []time.Duration) time.Duration {
	s := slices.Clone(l)
	slices.Sort(s)
	s = s[:len(s)-len(s)/100]
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	return sum / time.Duration(len(s))
}

// --- rules2_auth_write_fails ---

// caseRules2AuthWriteFails: when the write of an auth record fails the record
// is gone and its routes answer 503, refused names them with
// ProxyRefusedAuthNotWritten; the old password never passes; the next apply
// restores the route.
func caseRules2AuthWriteFails(t *testing.T, f *pfx) {
	r := newR2(t, f, "password")
	ctl := f.control()
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	build := func(a authFix) sdk.ProxyTable {
		return r.table(plainPWTable([]authFix{a}, func(bk *ruleBackends) []sdk.ProxyRoute {
			return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), a)}
		}))
	}
	ask := func(pw string) int {
		return r.get("http", plainPW, "/admin", "", "Authorization", basic(u, pw)).status
	}
	if out := r.apply(build(fx)); len(out.Refused) != 0 {
		t.Fatalf("a good table is refused: %+v", out.Refused)
	}
	if got := ask(fx.pw[u]); got != 200 {
		t.Fatalf("the right password answers %d before the failure, want 200", got)
	}
	rot := fx.rotated()
	ctl.FailNextAuthWrite()
	out := r.apply(build(rot))
	var recRefused, routeRefused bool
	for _, x := range out.Refused {
		if x.Reason != sdk.ProxyRefusedAuthNotWritten {
			continue
		}
		recRefused = recRefused || x.ID == fx.id
		routeRefused = routeRefused || x.ID == "r-admin"
	}
	if !recRefused || !routeRefused {
		t.Errorf("refused is %+v: want the record %s and the route r-admin, each with the reason %q", out.Refused, fx.id, sdk.ProxyRefusedAuthNotWritten)
	}
	before := r.bk.count("a")
	for name, pw := range map[string]string{"old password": fx.pw[u], "new password": rot.pw[u]} {
		if got := ask(pw); got != 503 {
			t.Errorf("after the failed write the %s answers %d, want 503 (the old record must not stay in force)", name, got)
		}
	}
	if got := r.get("http", plainPW, "/admin", "").status; got != 503 {
		t.Errorf("after the failed write a request without credentials answers %d, want 503", got)
	}
	if n := r.bk.count("a") - before; n != 0 {
		t.Errorf("the backend was reached %d times by a route whose record was not written", n)
	}
	if out := r.apply(build(rot)); len(out.Refused) != 0 {
		t.Errorf("the next apply is refused: %+v", out.Refused)
	}
	if got := ask(rot.pw[u]); got != 200 {
		t.Errorf("after the next apply the new password answers %d, want 200", got)
	}
	if got := ask(fx.pw[u]); got != 401 {
		t.Errorf("after the next apply the old password answers %d, want 401", got)
	}
}

// --- requests in flight ---

func (b *ruleBackends) setHold(letter string, d time.Duration) {
	b.get(letter)
	b.mu.Lock()
	b.hold[letter] = d
	b.mu.Unlock()
}

const mxHost = "mx.example.test"

// caseRules2InFlight: the limit, what takes no slot, the aborts.
func caseRules2InFlight(t *testing.T, f *pfx) {
	r := newR2(t, f, "max_requests", "password", "rate")
	fx := newAuthFix("/p401", "alice")
	build := func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := plainHost(mxHost)
		h.Guarded, h.StripBasic = true, true
		one := rid("one")
		r413 := withMax(bk.route("r-413", mxHost, "/p413", "a"), one, 1)
		r413.MaxBodyBytes = 50
		ans := withAnswer(withMax(bk.route("r-ans", mxHost, "/pans", "a"), one, 1), 404, "", false)
		tbl := f.table([]sdk.ProxyHost{h},
			withMax(bk.route("r-slow", mxHost, "/slow", "s"), rid("slow"), 2),
			withMax(bk.route("r-one", mxHost, "/one", "s"), one, 1),
			withMax(plainAuth(bk.route("r-401", mxHost, "/p401", "a"), fx), one, 1),
			withMax(withAllow(bk.route("r-403", mxHost, "/p403", "a"), "127.0.0.50/32"), one, 1),
			r413, ans,
			withMax(withRate(bk.route("r-429", mxHost, "/p429", "a"), rid("mxrate"), 1, 60), one, 1),
			withMax(bk.route("r-abort", mxHost, "/abort", "h"), rid("abort"), 2),
			withMax(bk.route("r-ws", mxHost, "/ws", "w"), rid("ws"), 2),
		)
		tbl.Auth = []sdk.ProxyAuthRecord{fx.record()}
		return tbl
	}
	r.apply(r.table(build))
	get := func(raw string) got { return r.get("http", mxHost, raw, "") }

	// the limit: three at once against a limit of two
	r.bk.setHold("s", 1200*time.Millisecond)
	three := func() []ruleVec {
		qs := make([]ruleVec, 3)
		for i := range qs {
			qs[i] = rq("", "", "http", mxHost, "/slow", pathrule.VectorWant{})
			qs[i].Timeout = 15 * time.Second
		}
		return qs
	}
	gs := r.fire(three()...)
	if s := statuses(gs); !slices.Equal(s, []int{200, 200, 503}) {
		t.Errorf("three at once against max_requests 2: statuses %v, want [200 200 503]", s)
	}
	for _, g := range gs {
		if g.status == 503 {
			if g.body != "service busy" {
				t.Errorf("the busy answer's body is %q, want %q", g.body, "service busy")
			}
			if v := g.h.Values("Retry-After"); len(v) > 0 {
				t.Errorf("the busy answer has Retry-After %q, want none", v)
			}
		}
	}
	busy := 0
	for _, l := range r.waitLines("r-slow", 3) {
		if l.Reason == sdk.ReasonBusy && l.Status == 503 {
			busy++
		}
	}
	if busy != 1 {
		t.Errorf("%d request lines with reason busy, want 1", busy)
	}
	// after one ends a new one passes
	r.bk.setHold("s", 0)
	if g := get("/slow"); g.status != 200 {
		t.Errorf("a request after the others ended answers %d, want 200", g.status)
	}

	// what takes no slot: the one slot is held, every other answer is its own
	r.bk.setHold("s", 3*time.Second)
	n := r.bk.count("s")
	held := make(chan got, 1)
	go func() { held <- r.get("http", mxHost, "/one", "") }()
	r.waitBackend("s", n+1)
	check := func(name string, g got, status int) {
		t.Helper()
		if g.status != status {
			t.Errorf("%s while the slot is held: %d, want %d (it must not take a slot nor be refused for want of one)", name, g.status, status)
		}
	}
	check("401 (no credentials)", get("/p401"), 401)
	check("403 (address)", get("/p403"), 403)
	check("413 (body)", r.send(rq("", "", "http", mxHost, "/p413", pathrule.VectorWant{}).body(200, false)), 413)
	check("the rule's own answer", get("/pans"), 404)
	check("429, the first request (counted, then busy)", get("/p429"), 503)
	check("429, the second request", get("/p429"), 429)
	if g := <-held; g.status != 200 {
		t.Errorf("the held request answered %d, want 200", g.status)
	}
	r.bk.setHold("s", 0)

	// aborts: 1,000 of each kind leave the count at zero
	r.bk.setHold("h", 100*time.Millisecond)
	for _, kind := range abortKinds {
		path, host := "/abort", mxHost
		if kind == "websocket_close" {
			path = "/ws"
		}
		for i := 0; i < 1000; i++ {
			r.abort(kind, host, path)
		}
		waitUntil(t, 15*time.Second, fmt.Sprintf("the count after the %s aborts to return to zero (two admitted, the third busy)", kind), func() bool {
			return slices.Equal(statuses(r.fire(r.slowReqs(host, path, kind, 3)...)), []int{200, 200, 503})
		})
	}
	// a WebSocket holds its slot while it is open
	r.wsHold(mxHost, "/ws")
}

func (r *r2) slowReqs(host, path, kind string, n int) []ruleVec {
	if kind == "websocket_close" { // a plain request on the WebSocket route's origin is not a visitor of it
		path = "/abort"
	}
	qs := make([]ruleVec, n)
	for i := range qs {
		qs[i] = rq("", "", "http", host, path, pathrule.VectorWant{})
	}
	return qs
}

// wsHold: two open WebSockets hold the two slots, the third upgrade is 503
// busy, and when they close the slots are free.
func (r *r2) wsHold(host, path string) {
	t := r.t
	open := func() (net *wsConn) { return openPlainWS(r, host, path) }
	a, b := open(), open()
	if a == nil || b == nil || a.status != 101 || b.status != 101 {
		t.Errorf("two WebSockets against max_requests 2: statuses %v %v, want 101 101", a.st(), b.st())
		a.close()
		b.close()
		return
	}
	c := open()
	if c.st() != 503 {
		t.Errorf("a third WebSocket against max_requests 2: %d, want 503 (an upgraded connection holds its slot while open)", c.st())
	}
	c.close()
	a.close()
	b.close()
	waitUntil(t, 15*time.Second, "the slots of the closed WebSockets to be free", func() bool {
		x, y := open(), open()
		ok := x.st() == 101 && y.st() == 101
		x.close()
		y.close()
		return ok
	})
}

type wsConn struct {
	conn   interface{ Close() error }
	status int
}

func (w *wsConn) st() int {
	if w == nil {
		return 0
	}
	return w.status
}

func (w *wsConn) close() {
	if w != nil && w.conn != nil {
		_ = w.conn.Close()
	}
}

func openPlainWS(r *r2, host, path string) *wsConn {
	c, err := r.f.dialRaw(false, "")
	if err != nil {
		return nil
	}
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", path, host)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		_ = c.Close()
		return nil
	}
	return &wsConn{conn: c, status: resp.StatusCode}
}

// --- rules2_in_flight_lost ---

// caseRules2InFlightLost: a counter that cannot be written or tracked answers
// 503 busy, never a pass.
func caseRules2InFlightLost(t *testing.T, f *pfx) {
	r := newR2(t, f, "max_requests")
	ctl := f.control()
	r.apply(r.table(plainPWTable(nil, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), withMax(bk.route("r-mx", plainPW, "/mx", "a"), rid("lost"), 2)}
	})))
	if g := r.get("http", plainPW, "/mx", ""); g.status != 200 {
		t.Fatalf("before the counter is lost: %d, want 200", g.status)
	}
	ctl.LoseCounters(true)
	defer ctl.LoseCounters(false)
	n := r.bk.count("a")
	for i := 0; i < 3; i++ {
		if g := r.get("http", plainPW, "/mx", ""); g.status != 503 || g.body != "service busy" {
			t.Errorf("with the counter lost: %d %q, want 503 %q", g.status, clipBody([]byte(g.body)), "service busy")
		}
	}
	if r.bk.count("a") != n {
		t.Errorf("the backend was reached while the counter was lost")
	}
	if g := r.get("http", plainPW, "/", ""); g.status != 200 {
		t.Errorf("a route without max_requests answers %d while a counter is lost, want 200", g.status)
	}
	l := r.waitLines("r-mx", 4)
	if last := l[len(l)-1]; last.Reason != sdk.ReasonBusy {
		t.Errorf("the line of a request refused for a lost counter has reason %q, want %q", last.Reason, sdk.ReasonBusy)
	}
	ctl.LoseCounters(false)
	waitUntil(t, 10*time.Second, "the counter to work again", func() bool { return r.get("http", plainPW, "/mx", "").status == 200 })
}

// --- rules2_long_timeout ---

func caseRules2LongTimeout(t *testing.T, f *pfx) {
	r := newR2(t, f, "long_timeout", "max_requests")
	r.apply(r.table(plainPWTable(nil, func(bk *ruleBackends) []sdk.ProxyRoute {
		long := func(id, path string, mx int) sdk.ProxyRoute {
			x := bk.route(id, plainPW, path, "a")
			x.ResponseTimeoutSeconds = pathrule.LongTimeout
			if mx > 0 {
				x = withMax(x, rid(id), mx)
			}
			return x
		}
		// every timeout over 300 is the long timeout, whatever tier a proxy
		// would round it to: it needs max_requests of 1 to 100 as 3600 does
		over := func(id, path string, secs, mx int) sdk.ProxyRoute {
			x := long(id, path, mx)
			x.ResponseTimeoutSeconds = secs
			return x
		}
		short := withMax(bk.route("r-short", plainPW, "/short", "a"), rid("short"), 1)
		short.ResponseTimeoutSeconds = 300
		return []sdk.ProxyRoute{long("r-ok", "/ok", 5), long("r-ok100", "/ok100", 100), long("r-nomx", "/nomx", 0), long("r-101", "/m101", 101), short,
			over("r-301", "/s301", 301, 0), over("r-1800", "/s1800", 1800, 0), over("r-1800ok", "/s1800ok", 1800, 5)}
	})))
	out := r.applied[len(r.applied)-1]
	refused := map[string]sdk.ProxyRefusedRoute{}
	for _, x := range out.Refused {
		refused[x.ID] = x
	}
	for _, id := range []string{"r-ok", "r-ok100", "r-short", "r-1800ok"} {
		if x, bad := refused[id]; bad {
			t.Errorf("route %s is refused (%s: %s), want accepted", id, x.Field, x.Reason)
		}
	}
	for _, id := range []string{"r-nomx", "r-101", "r-301", "r-1800"} {
		if x, ok := refused[id]; !ok || x.Field != "timeout" {
			t.Errorf("route %s with a timeout over 300 and no usable max_requests: refused %+v, want refused for the field timeout", id, x)
		}
	}
	for path, want := range map[string]int{"/ok": 200, "/ok100": 200, "/short": 200, "/nomx": 503, "/m101": 503, "/s301": 503, "/s1800": 503, "/s1800ok": 200} {
		if g := r.get("http", plainPW, path, ""); g.status != want {
			t.Errorf("%s answers %d, want %d", path, g.status, want)
		}
	}
}

// --- rules2_cookie_flags ---

func caseRules2CookieFlags(t *testing.T, f *pfx) {
	f.needFeatures(t, "cookies", "password", "rate", "response_headers")
	v, err := pathrule.LoadVectors(rules15fJSON)
	if err != nil {
		t.Fatal(err)
	}
	fx := newAuthFix("/ckauth", "alice")
	g := ruleGroup{name: "rules2_cookie_flags", tables: map[string]ruleTable{}}
	type route struct {
		path, letter string
		flags        pathrule.Cookies
	}
	var routes []route
	add := func(name string, flags pathrule.Cookies, lines []string, want []string) {
		i := len(routes)
		rt := route{fmt.Sprintf("/ck%02d", i), fmt.Sprintf("c%02d", i), flags}
		routes = append(routes, rt)
		w := served(fmt.Sprintf("r-ck%02d", i), rt.letter, rt.path)
		w.SetCookie = append([]string{}, want...)
		q := rq("cookies/"+name+"/443", "cookies", "https", pwHost, rt.path, w)
		q.BackendHeaders = map[string][]string{"Set-Cookie": lines}
		g.reqs = append(g.reqs, q)
	}
	for i, c := range v.Cookie {
		if !headerSafe(c.Line) {
			continue // an HTTP/1.1 header cannot carry it: the backend's server would refuse or rewrite the line
		}
		var want []string
		if c.OK {
			want = []string{c.Out}
		}
		add(fmt.Sprintf("vector_%02d", i), c.Flags, []string{c.Line}, want)
	}
	// several lines in one answer: each flagged alone, an unparsable one removed alone
	all := pathrule.Cookies{Secure: true, HTTPOnly: true, SameSite: "lax"}
	lines := []string{"a=1", "b=2; Secure", "garbage", "c=3; httponly; samesite=Strict", "d=4; Path=/", "e=5; Expires=Wed, 21 Oct 2015 07:28:00 GMT"}
	var want []string
	for _, l := range lines {
		if out, ok := pathrule.CookieFlags(l, all); ok {
			want = append(want, out)
		}
	}
	add("several_lines", all, lines, want)
	add("no_flags_asked", pathrule.Cookies{}, []string{"a=1; Path=/", "b=2"}, []string{"a=1; Path=/", "b=2"})

	g.tables["cookies"] = pwTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		var out []sdk.ProxyRoute
		for i, r := range routes {
			x := bk.route(fmt.Sprintf("r-ck%02d", i), pwHost, r.path, r.letter)
			if r.flags != (pathrule.Cookies{}) {
				x.Cookies = &sdk.ProxyCookies{Secure: r.flags.Secure, HTTPOnly: r.flags.HTTPOnly, SameSite: r.flags.SameSite}
			}
			out = append(out, x)
		}
		// the refusals of the proxy carry neither the cookie flags nor the
		// route's response headers: each route also sets X-Rule-Marker, which
		// a refusal must not have (a proxy that put the rule's headers on its
		// own answers fails here)
		marked := func(r sdk.ProxyRoute) sdk.ProxyRoute {
			return withHeaders(r, map[string]string{"X-Rule-Marker": "1"}, nil)
		}
		auth := marked(withAuth(bk.route("r-ckauth", pwHost, "/ckauth", "a"), fx))
		auth.Cookies = &sdk.ProxyCookies{Secure: true}
		rate := marked(withRate(bk.route("r-ckrate", pwHost, "/ckrate", "a"), rid("ckrate"), 1, 60))
		rate.Cookies = &sdk.ProxyCookies{Secure: true}
		nb := marked(bk.route("r-cknb", pwHost, "/cknb", ""))
		nb.Cookies = &sdk.ProxyCookies{Secure: true}
		return append(out, auth, rate, nb)
	})
	noCookie := func(w pathrule.VectorWant) pathrule.VectorWant {
		w.Absent = []string{"Set-Cookie", "X-Rule-Marker"}
		return w
	}
	g.reqs = append(g.reqs,
		// no flags on a refusal of the proxy: 401, 429, 503
		rq("cookies/401_has_none/443", "cookies", "https", pwHost, "/ckauth", noCookie(w401("r-ckauth"))),
		rq("cookies/429_has_none/443", "cookies", "https", pwHost, "/ckrate", noCookie(w429("r-ckrate", sdk.ReasonRate))).peer("127.0.0.60").rep(2, "a", 1).win(lockWin, lockRoom()),
		rq("cookies/503_has_none/443", "cookies", "https", pwHost, "/cknb", noCookie(answered(503, "r-cknb", sdk.ReasonNoBackend))),
	)
	runRuleGroup(t, f, g)
}

// --- rules2_request_headers ---

func caseRules2RequestHeaders(t *testing.T, f *pfx) {
	f.needFeatures(t, "request_headers")
	runRuleGroup(t, f, mustRuleGroup(t, "rules2_request_headers"))
	r := newR2(t, f, "request_headers")
	// every closed name, and `set` of a remove-only name, is refused and closed
	var names []string
	for _, n := range pathrule.ClosedRequestHeaders {
		if strings.HasSuffix(n, "-") {
			n += "x" // the prefix rules: "podos-" and "sec-websocket-"
		}
		names = append(names, http.CanonicalHeaderKey(n))
	}
	r.apply(r.table(plainPWTable(nil, func(bk *ruleBackends) []sdk.ProxyRoute {
		out := []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "a")}
		for i, n := range names {
			x := bk.route(fmt.Sprintf("r-set%02d", i), plainPW, fmt.Sprintf("/set%02d", i), "a")
			x.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{n, "x"}}}
			y := bk.route(fmt.Sprintf("r-rm%02d", i), plainPW, fmt.Sprintf("/rm%02d", i), "a")
			y.RequestHeaders = &sdk.ProxyReqHeaders{Remove: []string{n}}
			out = append(out, x, y)
		}
		for i, s := range pathrule.RequestHeaderNames {
			if s.Mode == pathrule.RemoveOnly {
				x := bk.route(fmt.Sprintf("r-ro%02d", i), plainPW, fmt.Sprintf("/ro%02d", i), "a")
				x.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{s.Name, "x"}}}
				out = append(out, x)
			}
		}
		return out
	})))
	refused := map[string]sdk.ProxyRefusedRoute{}
	for _, x := range r.applied[0].Refused {
		refused[x.ID] = x
	}
	check := func(id, path string) {
		x, ok := refused[id]
		if !ok || !strings.HasPrefix(x.Field, "request_headers") {
			t.Errorf("route %s (%s): refused %+v, want refused for a request_headers field", id, path, x)
			return
		}
		if g := r.get("http", plainPW, path, ""); g.status != 503 {
			t.Errorf("the refused route %s answers %d, want 503", id, g.status)
		}
	}
	for i := range names {
		check(fmt.Sprintf("r-set%02d", i), fmt.Sprintf("/set%02d", i))
		check(fmt.Sprintf("r-rm%02d", i), fmt.Sprintf("/rm%02d", i))
	}
	for i, s := range pathrule.RequestHeaderNames {
		if s.Mode == pathrule.RemoveOnly {
			check(fmt.Sprintf("r-ro%02d", i), fmt.Sprintf("/ro%02d", i))
		}
	}
}

// --- rules2_order ---

func caseRules2Order(t *testing.T, f *pfx) {
	f.needFeatures(t, "password", "rate", "max_requests", "answer", "address")
	fx := newAuthFix("/o", "alice")
	right, u := fx.auth(fx.user(0)), fx.user(0)
	_ = u
	g := ruleGroup{name: "rules2_order", tables: map[string]ruleTable{"order": pwTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		mx := rid("ordmx")
		o := withMax(withRate(withAllow(withAuth(bk.route("r-o", pwHost, "/o", "a"), fx), "127.0.0.2/32"), rid("ordrate"), 1, 60), mx, 1)
		o.MaxBodyBytes = 100
		ans := withAnswer(withMax(bk.route("r-ans", pwHost, "/ans", "a"), mx, 1), 410, "", false)
		ans.MaxBodyBytes = 100
		return []sdk.ProxyRoute{o, ans, withMax(bk.route("r-busy", pwHost, "/busy", "s"), mx, 1)}
	})}}
	post := func(q ruleVec) ruleVec { return q.body(200, false).win(lockWin, lockRoom()) }
	g.reqs = append(g.reqs,
		// 403 first, whatever else is wrong with the request
		post(rq("order/403_first/443", "order", "https", pwHost, "/o", answered(403, "r-o", sdk.ReasonAddress)).hdr("Authorization", fx.wrong(u))),
		// then 401, before the rate and the body limit
		post(rq("order/401_before_413/443", "order", "https", pwHost, "/o", w401("r-o")).peer("127.0.0.2")),
		// the rate counts requests that passed 403 and 401; the first is within it, the body is too big
		post(rq("order/413_after_rate_pass/443", "order", "https", pwHost, "/o", answered(413, "r-o", sdk.ReasonBodyTooLarge)).peer("127.0.0.2").hdr("Authorization", right)),
		// the second is over the rate: 429 before 413
		post(rq("order/429_before_413/443", "order", "https", pwHost, "/o", w429("r-o", sdk.ReasonRate)).peer("127.0.0.2").hdr("Authorization", right)),
		// 413 before the rule's answer
		post(rq("order/413_before_answer/443", "order", "https", pwHost, "/ans", answered(413, "r-ans", sdk.ReasonBodyTooLarge))),
	)
	rr := runRuleGroup(t, f, g)
	if t.Failed() {
		return
	}
	// the answer before 503 busy: the one slot is held
	r := &r2{t: t, f: f, bk: rr.bk, rr: rr}
	rr.bk.setHold("s", 3*time.Second)
	n := rr.bk.count("s")
	held := make(chan got, 1)
	go func() { held <- r.get("https", pwHost, "/busy", "") }()
	r.waitBackend("s", n+1)
	if g := r.get("https", pwHost, "/ans", ""); g.status != 410 || g.body != "410 Gone" {
		t.Errorf("the rule's own answer while the slot is held: %d %q, want 410 %q (before 503 busy)", g.status, g.body, "410 Gone")
	}
	if g := r.get("https", pwHost, "/busy", ""); g.status != 503 || g.body != "service busy" {
		t.Errorf("a request over max_requests: %d %q, want 503 %q", g.status, g.body, "service busy")
	}
	if g := <-held; g.status != 200 {
		t.Errorf("the held request answered %d, want 200", g.status)
	}
	rr.bk.setHold("s", 0)
}

// --- rules2_table_change_under_load ---

// caseRules2TableChange: under load a password is rotated, a user added and
// removed, and the route moved between exact and prefix, then an address rule
// is moved the same way; not one answer of 200 without the right credentials
// (or from the denied address) at any moment, and every credential change is
// in force when its apply returns.
func caseRules2TableChange(t *testing.T, f *pfx) {
	r := newR2(t, f, "password", "address", "exact")
	alice := newAuthFix("/admin", "alice", "bob")
	ua, ub := alice.names[0], alice.names[1]
	build := func(a authFix, exact bool, users ...string) sdk.ProxyTable {
		sub := a
		sub.names = users
		return r.table(plainPWTable([]authFix{sub}, func(bk *ruleBackends) []sdk.ProxyRoute {
			adm := plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), a)
			adm.Exact = exact
			ip := withAllow(bk.route("r-ip", plainPW, "/ip", "a"), "127.0.0.50/32")
			ip.Exact = exact
			return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), adm, ip}
		}))
	}
	r.apply(build(alice, false, ua))
	var violations atomic.Int64
	var total atomic.Int64
	var first atomic.Value
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				path := []string{"/admin", "/ip"}[i%2]
				resp, _, err := r.rr.exchange(t, rq("", "", "http", plainPW, path, pathrule.VectorWant{}))
				if err != nil {
					continue
				}
				total.Add(1)
				if resp.StatusCode == 200 {
					violations.Add(1)
					first.CompareAndSwap(nil, fmt.Sprintf("%s answered 200 to a visitor without the right credentials", path))
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	ask := func(peer, a, user, pw string, want int, what string) {
		t.Helper()
		if g := r.get("http", plainPW, "/admin", peer, "Authorization", basic(user, pw)); g.status != want {
			t.Errorf("%s: %d, want %d", what, g.status, want)
		}
	}
	// rotation: the hash is replaced in one write
	rot := alice.rotated()
	r.apply(build(rot, false, ua, ub))
	ask("127.0.0.3", "", ua, alice.pw[ua], 401, "after the rotation the old password of "+"the first user")
	ask("127.0.0.3", "", ua, rot.pw[ua], 200, "after the rotation the new password")
	// a user added and removed
	r.apply(build(rot, false, ua, ub))
	ask("127.0.0.4", "", ub, rot.pw[ub], 200, "the user in the record")
	r.apply(build(rot, false, ua))
	ask("127.0.0.4", "", ub, rot.pw[ub], 401, "after the user was removed")
	ask("127.0.0.4", "", ua, rot.pw[ua], 200, "the user that stayed")
	// exact and prefix, both ways, several times
	for i := 0; i < 6; i++ {
		r.apply(build(rot, i%2 == 0, ua))
		ask("127.0.0.5", "", ua, rot.pw[ua], 200, "after a move between exact and prefix")
	}
	close(stop)
	wg.Wait()
	stop = make(chan struct{}) // the deferred close
	if n := violations.Load(); n > 0 {
		t.Errorf("%d of %d answers during the table changes were 200 without the right credentials (first: %v)", n, total.Load(), first.Load())
	}
	if total.Load() < 100 {
		t.Errorf("only %d requests of load during the changes: the case proves little", total.Load())
	}
}

// --- rules2_script_failure_closes ---

func caseRules2ScriptFailure(t *testing.T, f *pfx) {
	r := newR2(t, f, "password", "rate", "max_requests", "request_headers", "cookies")
	ctl := f.control()
	fx := newAuthFix("/pw", "alice")
	u := fx.user(0)
	secret := "exception holding " + fx.pw[u] // the text a thrown error would carry
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		rq := bk.route("r-rq", plainPW, "/rq", "a")
		rq.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", "/rq"}}}
		ck := bk.route("r-ck", plainPW, "/ck", "c")
		ck.Cookies = &sdk.ProxyCookies{Secure: true, HTTPOnly: true}
		return []sdk.ProxyRoute{
			bk.route("r-root", plainPW, "", "b"),
			plainAuth(bk.route("r-pw", plainPW, "/pw", "a"), fx),
			withRate(bk.route("r-rate", plainPW, "/rate", "a"), rid("sf-rate"), 100, 60),
			withMax(bk.route("r-mx", plainPW, "/mx", "a"), rid("sf-mx"), 5),
			rq, ck,
		}
	})))
	r.bk.get("c")
	r.bk.mu.Lock()
	r.bk.reply["c"] = http.Header{"Set-Cookie": {"id=1; Path=/"}}
	r.bk.mu.Unlock()
	right := fx.auth(u)
	pass := func() {
		t.Helper()
		for path, hdr := range map[string][]string{"/pw": {"Authorization", right}, "/rate": nil, "/mx": nil, "/rq": nil} {
			if g := r.get("http", plainPW, path, "", hdr...); g.status != 200 {
				t.Fatalf("before the failure %s answers %d, want 200", path, g.status)
			}
		}
		g := r.get("http", plainPW, "/ck", "")
		if g.status != 200 || len(g.h.Values("Set-Cookie")) != 1 || !strings.Contains(g.h.Get("Set-Cookie"), "Secure") {
			t.Fatalf("before the failure /ck answers %d with Set-Cookie %q, want 200 with flags", g.status, g.h.Values("Set-Cookie"))
		}
	}
	pass()
	ctl.ThrowInScripts(true, secret)
	defer ctl.ThrowInScripts(false, "")
	before := r.bk.count("a")
	for path, hdr := range map[string][]string{"/pw": {"Authorization", right}, "/rate": nil, "/mx": nil, "/rq": nil} {
		if g := r.get("http", plainPW, path, "", hdr...); g.status != 503 {
			t.Errorf("a script step that throws on %s: %d, want 503 (never a pass)", path, g.status)
		}
	}
	if n := r.bk.count("a") - before; n != 0 {
		t.Errorf("the backend was reached %d times through a route whose script step threw", n)
	}
	if g := r.get("http", plainPW, "/ck", ""); len(g.h.Values("Set-Cookie")) > 0 {
		t.Errorf("a cookie filter that throws: the answer carries Set-Cookie %q, want none", g.h.Values("Set-Cookie"))
	}
	if g := r.get("http", plainPW, "/", ""); g.status != 200 {
		t.Errorf("a route with no new field answers %d while scripts throw, want 200", g.status)
	}
	waitUntil(t, 10*time.Second, "the fixed marker in the plugin's stderr", func() bool {
		s := ctl.Stderr()
		return strings.Contains(s, "podos-js-fail") || strings.Contains(s, "podos-lua-fail")
	})
	for _, n := range append(fx.needles(), secret) {
		if strings.Contains(ctl.Stderr(), n) {
			t.Errorf("the plugin's stderr holds a secret or the text of the exception (%d bytes of it): it must log the fixed marker only", len(n))
		}
	}
	ctl.ThrowInScripts(false, "")
	waitUntil(t, 10*time.Second, "the routes to answer again after the failure", func() bool {
		return r.get("http", plainPW, "/pw", "", "Authorization", right).status == 200
	})
}

// --- rules2_table_at_caps ---

func caseRules2TableAtCaps(t *testing.T, f *pfx) {
	r := newR2(t, f, "password", "rate", "max_requests", "cookies", "request_headers")
	const n = pathrule.MaxServerAuthRecords // 8 environments of 32 records
	users := make([]string, pathrule.MaxUsers)
	for i := range users {
		users[i] = fmt.Sprintf("u%02d", i)
	}
	fixes := make([]authFix, n)
	for i := range fixes {
		fixes[i] = newAuthFix(fmt.Sprintf("/c%03d", i), users...)
	}
	r.bk.setHold("a", 0)
	r.bk.get("a")
	r.bk.mu.Lock()
	r.bk.reply["a"] = http.Header{"Set-Cookie": {"c=1"}}
	r.bk.mu.Unlock()
	out := r.apply(r.table(plainPWTable(fixes, func(bk *ruleBackends) []sdk.ProxyRoute {
		var routes []sdk.ProxyRoute
		for i, fx := range fixes {
			x := plainAuth(bk.route(fmt.Sprintf("r-c%03d", i), plainPW, fmt.Sprintf("/c%03d", i), "a"), fx)
			x = withRate(withMax(x, rid(fmt.Sprint("m", i)), 100), rid(fmt.Sprint("r", i)), 100000, 60)
			x.Cookies = &sdk.ProxyCookies{Secure: true, HTTPOnly: true, SameSite: "lax"}
			x.RequestHeaders = &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", fmt.Sprintf("/c%03d", i)}}, Remove: []string{"Cookie"}}
			routes = append(routes, x)
		}
		return routes
	})))
	if len(out.Refused) != 0 {
		t.Fatalf("a table of %d records of %d users and %d rule routes: %d refused (first %+v)", n, pathrule.MaxUsers, n, len(out.Refused), out.Refused[0])
	}
	for i, fx := range fixes {
		path := fmt.Sprintf("/c%03d", i)
		user := fx.names[i%len(fx.names)]
		if g := r.get("http", plainPW, path, ""); g.status != 401 {
			t.Errorf("%s without credentials: %d, want 401", path, g.status)
			continue
		}
		if g := r.get("http", plainPW, path, "", "Authorization", fx.wrong(user)); g.status != 401 {
			t.Errorf("%s with a wrong password: %d, want 401", path, g.status)
		}
		for k := 0; k < 2; k++ {
			g := r.get("http", plainPW, path, "", "Authorization", fx.auth(user), "Cookie", "x=1")
			if g.status != 200 {
				t.Errorf("%s with the right password (ask %d): %d, want 200", path, k+1, g.status)
				continue
			}
			if c := g.h.Values("Set-Cookie"); len(c) != 1 || c[0] != "c=1; Secure; HttpOnly; SameSite=Lax" {
				t.Errorf("%s: Set-Cookie %q, want the flags added once", path, c)
			}
		}
		if h := r.bk.last("a").Header; h.Get("X-Forwarded-Prefix") != path || h.Get("Authorization") != "" || h.Get("Cookie") != "" {
			t.Errorf("%s: the backend saw X-Forwarded-Prefix %q, Authorization %q, Cookie %q", path, h.Get("X-Forwarded-Prefix"), h.Get("Authorization"), h.Get("Cookie"))
		}
	}
	ctx, cancel := context30()
	defer cancel()
	st, err := f.core.ProxyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ZonesFull) > 0 || st.ScriptFailures > 0 || st.Evictions > 0 {
		t.Errorf("status after the table at its caps: zones full %v, script failures %d, evictions %d, want none", st.ZonesFull, st.ScriptFailures, st.Evictions)
	}
}

// --- rules2_secrets_never_logged ---

// caseRules2SecretsNeverLogged runs the password flows (wrong, right, locked, a
// failed write, a script failure) and then searches the plugin's stderr, the
// access lines, every apply answer (refused reasons included) and the status
// for every key, hash, password, user name and Authorization value used.
func caseRules2SecretsNeverLogged(t *testing.T, f *pfx) {
	r := newR2(t, f, "password")
	ctl := f.control()
	fx := newAuthFix("/admin", "alice", "bob")
	ua := fx.user(0)
	needles := fx.needles()
	build := func(a authFix) sdk.ProxyTable {
		return r.table(plainPWTable([]authFix{a}, func(bk *ruleBackends) []sdk.ProxyRoute {
			return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), a)}
		}))
	}
	r.apply(build(fx))
	for i := 0; i < 12; i++ { // wrong tries to the lock, right, none, a malformed value, a bearer value
		r.get("http", plainPW, "/admin", "127.0.0.71", "Authorization", fx.wrong(ua))
	}
	r.get("http", plainPW, "/admin", "127.0.0.71", "Authorization", fx.auth(ua))
	r.get("http", plainPW, "/admin", "127.0.0.72", "Authorization", fx.auth(fx.user(1)))
	r.get("http", plainPW, "/admin", "127.0.0.72")
	r.get("http", plainPW, "/admin", "127.0.0.72", "Authorization", "Basic "+fx.pw[ua])
	r.get("http", plainPW, "/", "127.0.0.72", "Authorization", fx.auth(ua))
	rot := fx.rotated()
	needles = append(needles, rot.needles()...)
	ctl.FailNextAuthWrite()
	r.apply(build(rot))
	r.get("http", plainPW, "/admin", "127.0.0.73", "Authorization", rot.auth(ua))
	r.apply(build(rot))
	r.get("http", plainPW, "/admin", "127.0.0.73", "Authorization", rot.auth(ua))
	throw := "exception holding " + rot.pw[ua] + " and " + rot.auth(ua)
	needles = append(needles, throw)
	ctl.ThrowInScripts(true, throw)
	r.get("http", plainPW, "/admin", "127.0.0.74", "Authorization", rot.auth(ua))
	ctl.ThrowInScripts(false, "")
	time.Sleep(1500 * time.Millisecond) // the lines and the stderr reach their readers

	ctx, cancel := context30()
	defer cancel()
	st, err := f.core.ProxyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stJSON, _ := json.Marshal(st)
	lines, _ := json.Marshal(f.core.ProxyLines(""))
	applies, _ := json.Marshal(r.applied)
	for what, text := range map[string]string{
		"stderr": ctl.Stderr(), "access lines": string(lines), "apply answers": string(applies), "status": string(stJSON),
	} {
		for _, n := range needles {
			if n != "" && strings.Contains(text, n) {
				t.Errorf("%s hold a secret of the cases (a key, hash, password, user name or Authorization value of %d bytes)", what, len(n))
			}
		}
	}
}

// --- rules2_refuse_vectors ---

// caseRules2RefuseVectors: the plugin's own checks agree with the vectors of
// round 15f-2 (the 15f-1 ones are rules_refuse_vectors'): every accept vector
// applies, every refuse vector comes back in refused (CheckFields, CheckAuth
// and CheckLongTimeout), closed (503).
func caseRules2RefuseVectors(t *testing.T, f *pfx) {
	v, err := pathrule.LoadVectors(rules15fJSON)
	if err != nil {
		t.Fatal(err)
	}
	r := newR2(t, f)
	have := f.core.Hellos()[0].Features
	declared := func(fl pathrule.Fields, timeout int) bool {
		for _, p := range featuresOf(fl, timeout) {
			if !slices.Contains(have, p) {
				return false
			}
		}
		return true
	}
	type item struct {
		name, field string
		refuse      bool
		fields      pathrule.Fields
		auth        *pathrule.AuthRecord
		timeout     int
	}
	var plain, special []item
	for _, a := range v.Accept {
		if !round15f2Vector(a.Fields, a.Auth, a.Timeout) {
			continue
		}
		if !declared(a.Fields, a.Timeout) {
			t.Logf("accept vector %s needs a feature this plugin does not declare: not run", a.Name)
			continue
		}
		it := item{a.Name, "", false, a.Fields, a.Auth, a.Timeout}
		if a.Auth != nil || a.Timeout != 0 {
			special = append(special, it)
		} else {
			plain = append(plain, it)
		}
	}
	for _, x := range v.Refuse {
		if !round15f2Vector(x.Fields, x.Auth, x.Timeout) {
			continue
		}
		it := item{x.Name, x.Field, true, x.Fields, x.Auth, x.Timeout}
		if x.Auth != nil || x.Timeout != 0 {
			special = append(special, it)
		} else {
			plain = append(plain, it)
		}
	}
	b := newBackend(t, "a", nil)
	one := func(batch []item) {
		t.Helper()
		var routes []sdk.ProxyRoute
		var recs []sdk.ProxyAuthRecord
		recSeen := map[string]bool{}
		for i, it := range batch {
			id := fmt.Sprintf("r-v%03d", i)
			x := rt(id, "shop.test", fmt.Sprintf("/v%03d", i), b)
			setFields(&x, it.fields)
			if it.timeout != 0 {
				x.ResponseTimeoutSeconds = it.timeout
			}
			needsRecord := it.fields.Auth != "" && it.auth == nil && !it.refuse
			if it.auth != nil {
				x.Auth = it.auth.ID
				if !recSeen[it.auth.ID] {
					recSeen[it.auth.ID] = true
					rec := sdk.ProxyAuthRecord{ID: it.auth.ID, Realm: it.auth.Realm, Key: it.auth.Key, Users: []sdk.ProxyAuthUser{}}
					for _, u := range it.auth.Users {
						rec.Users = append(rec.Users, sdk.ProxyAuthUser{Name: u.Name, Hash: u.Hash})
					}
					recs = append(recs, rec)
				}
			} else if needsRecord && !recSeen[x.Auth] {
				recSeen[x.Auth] = true
				recs = append(recs, sdk.ProxyAuthRecord{ID: x.Auth, Realm: "Private", Key: strings.Repeat("00", 32), Users: []sdk.ProxyAuthUser{}})
			}
			routes = append(routes, x)
		}
		tbl := f.table([]sdk.ProxyHost{plainHost("shop.test")}, append(routes, rt("r-0", "shop.test", "/", b))...)
		tbl.Auth = recs
		out := r.apply(tbl)
		refused := map[string]sdk.ProxyRefusedRoute{}
		for _, x := range out.Refused {
			refused[x.ID] = x
		}
		for i, it := range batch {
			id := fmt.Sprintf("r-v%03d", i)
			got, isRefused := refused[id]
			if it.auth != nil && it.refuse {
				got, isRefused = refused[it.auth.ID] // a record that fails CheckAuth is named by its own id
				if !isRefused {
					got, isRefused = refused[id]
				}
			}
			switch {
			case it.refuse && !isRefused:
				t.Errorf("refuse vector %s: not refused (field %q)", it.name, it.field)
			case !it.refuse && isRefused:
				t.Errorf("accept vector %s: refused for %q: %s", it.name, got.Field, got.Reason)
			case it.refuse && it.auth == nil:
				if it.field != got.Field && !strings.HasPrefix(it.field, got.Field) && !strings.HasPrefix(got.Field, it.field) {
					t.Errorf("refuse vector %s: refused for the field %q, the vector names %q", it.name, got.Field, it.field)
				}
			case it.refuse && it.auth != nil && got.Reason != sdk.ProxyRefusedAuthNotWritten:
				t.Errorf("refuse vector %s: the record is refused with %q, want %q", it.name, got.Reason, sdk.ProxyRefusedAuthNotWritten)
			}
			if isRefused && (len(got.Reason) == 0 || len(got.Reason) > sdk.MaxRefusedReason) {
				t.Errorf("vector %s: reason of %d bytes", it.name, len(got.Reason))
			}
			if it.refuse && !(it.auth != nil && it.auth.ID == "") { // a route cannot name an empty id
				if g := r.get("http", "shop.test", fmt.Sprintf("/v%03d", i), ""); g.status != 503 {
					t.Errorf("refuse vector %s: the route answers %d, want 503", it.name, g.status)
				}
			}
		}
	}
	if len(plain) > 0 {
		one(plain)
	}
	for _, it := range special { // a record or a timeout each: records with one id may differ between vectors
		one([]item{it})
	}
}

// featuresOf names the features a vector's fields and timeout need.
func featuresOf(fl pathrule.Fields, timeout int) []string {
	var out []string
	if fl.Auth != "" {
		out = append(out, sdk.FeaturePassword)
	}
	if fl.Rate != nil {
		out = append(out, sdk.FeatureRate)
	}
	if fl.MaxRequests != nil {
		out = append(out, sdk.FeatureMaxRequests)
	}
	if fl.Cookies != nil {
		out = append(out, sdk.FeatureCookies)
	}
	if fl.RequestHeaders != nil {
		out = append(out, sdk.FeatureRequestHeaders)
	}
	if timeout > pathrule.MaxPlainTimeout {
		out = append(out, sdk.FeatureLongTimeout)
	}
	return out
}

var _ = sort.Strings

// --- rules2_password_lines_in_mode_off ---

// caseRules2PasswordLinesInModeOff: with access log mode off a counted
// password failure still reaches the core as a line (the guessing alarm counts
// them); nothing else of the route does.
func caseRules2PasswordLinesInModeOff(t *testing.T, f *pfx) {
	r := newR2(t, f, "password")
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		a := plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), fx)
		a.Access = sdk.AccessOff
		return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), a}
	})))
	for i := 0; i < 5; i++ {
		if g := r.get("http", plainPW, "/admin", "127.0.0.81", "Authorization", fx.wrong(u)); g.status != 401 {
			t.Fatalf("wrong password %d answers %d, want 401", i+1, g.status)
		}
	}
	for i := 0; i < 5; i++ { // no credentials: no line in mode off
		if g := r.get("http", plainPW, "/admin", "127.0.0.83"); g.status != 401 {
			t.Fatalf("no credentials %d answers %d, want 401", i+1, g.status)
		}
	}
	if g := r.get("http", plainPW, "/admin", "127.0.0.82", "Authorization", fx.auth(u)); g.status != 200 {
		t.Fatalf("the right password answers %d, want 200", g.status)
	}
	l := r.waitLines("r-admin", 5)
	time.Sleep(700 * time.Millisecond) // a line that must not come
	l = r.lines("r-admin")
	if len(l) != 5 {
		t.Errorf("access mode off: %d lines on the route, want exactly the 5 counted password failures (none for the requests without credentials)", len(l))
	}
	for _, x := range l {
		if x.Status != 401 || x.Reason != sdk.ReasonPasswordWrong {
			t.Errorf("access mode off: a line with status %d reason %q, want only 401 with reason %q", x.Status, x.Reason, sdk.ReasonPasswordWrong)
		}
	}
}

// headerSafe: the line can be a header value that a Go server sends as it is.
func headerSafe(l string) bool {
	for i := 0; i < len(l); i++ {
		if c := l[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}
