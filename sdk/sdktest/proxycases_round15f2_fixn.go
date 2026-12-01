package sdktest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Cases of the fixes after the reviews of round 15f-2 (PROTOCOL.md 13.12 and
// 13.13): the lock under many uncounted visitors, more than one Authorization
// line, a password route on port 80 of a TLS host, the 400 of the guard counted
// for its route, and the zones a status call names.

// peerIP is the i-th source address of a case that needs many clients: base is
// the second octet (127.base.x.y), up to 250*250 of them. Needs Linux.
func peerIP(base, i int) string {
	return fmt.Sprintf("127.%d.%d.%d", base, i/250, 1+i%250)
}

// --- rules2_password_lock_visitors ---

// caseRules2LockVisitors: a client locks itself (10 counted failures, then
// 429); 9,000 other clients (distinct IPv4 peers) ask the route once without
// credentials (401, not counted); in the same window the first client sends the
// right password and is still locked (429). A request that counts nothing must
// not cost the lock of another client a place in a table.
func caseRules2LockVisitors(t *testing.T, f *pfx) {
	if runtime.GOOS != "linux" {
		t.Skip("rules2_password_lock_visitors needs Linux: 9,000 source addresses of 127.0.0.0/8")
	}
	const visitors = 9000
	r := newR2(t, f, "password")
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-root", plainPW, "", "b"), plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), fx)}
	})))
	alignWindow(t, lockWin, 40*time.Second) // the whole case is in one window
	const me = "127.0.0.71"
	ask := func(peer, auth string) int {
		if auth == "" {
			return r.get("http", plainPW, "/admin", peer).status
		}
		return r.get("http", plainPW, "/admin", peer, "Authorization", auth).status
	}
	for i := 0; i < 10; i++ {
		if got := ask(me, fx.wrong(u)); got != 401 {
			t.Fatalf("failure %d answers %d, want 401", i+1, got)
		}
	}
	if got := ask(me, fx.wrong(u)); got != 429 {
		t.Fatalf("the eleventh failure answers %d, want 429 (locked)", got)
	}
	if got := ask(me, fx.auth(u)); got != 429 {
		t.Fatalf("the right password of a locked client answers %d, want 429", got)
	}
	// the visitors: each asks once without credentials, in 16 streams
	var next, bad atomic.Int64
	var first atomic.Value
	var wg sync.WaitGroup
	started := time.Now()
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= visitors {
					return
				}
				resp, _, err := r.rr.exchange(t, rq("", "", "http", plainPW, "/admin", pathrule.VectorWant{}).peer(peerIP(20, i)))
				if err != nil || resp.StatusCode != 401 {
					bad.Add(1)
					first.CompareAndSwap(nil, fmt.Sprintf("visitor %d: %v %v", i, resp != nil, err))
				}
			}
		}()
	}
	wg.Wait()
	t.Logf("%d visitors in %s", visitors, time.Since(started).Round(time.Millisecond))
	if n := bad.Load(); n > 0 {
		t.Fatalf("%d of %d visitors without credentials did not get 401 (first: %v)", n, visitors, first.Load())
	}
	if left := time.Duration(lockWin)*time.Second - time.Duration(time.Now().UnixNano())%(lockWin*time.Second); left < 3*time.Second {
		t.Skipf("the window turned during the visitors (%s left): the lock is over, nothing to assert", left)
	}
	if got := ask(me, fx.auth(u)); got != 429 {
		t.Errorf("after %d visitors without credentials the locked client's right password answers %d, want 429: uncounted requests must not evict a lock", visitors, got)
	}
	if got := ask(me, fx.wrong(u)); got != 429 {
		t.Errorf("after the visitors a wrong password of the locked client answers %d, want 429", got)
	}
}

// --- rules2_authorization_lines ---

// rawGet writes a request line and header lines as they are (a map cannot
// repeat a header) as the peer and returns the answer.
func (r *r2) rawGet(peer, host, path string, headers ...string) (int, string) {
	r.t.Helper()
	q := rq("", "", "http", host, path, pathrule.VectorWant{}).peer(peer)
	c, err := r.rr.dial(q)
	if err != nil {
		r.t.Skipf("peer %s: %v", peer, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, host)
	for _, h := range headers {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(c, sb.String()); err != nil {
		r.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		r.t.Fatalf("no answer to %q: %v", headers, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return resp.StatusCode, string(b)
}

// caseRules2AuthorizationLines: more than one Authorization header line is
// 400 on every host (which line the application reads is not the proxy's to
// guess): nothing reaches a backend, no failure is counted for the lock and no
// line has the reason password_wrong.
func caseRules2AuthorizationLines(t *testing.T, f *pfx) {
	r := newR2(t, f, "password")
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	const other = "other.example.test"
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{
			bk.route("r-root", plainPW, "", "b"),
			plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), fx),
			bk.route("r-other", other, "", "c"),
		}
	})))
	right, wrong := "Authorization: "+fx.auth(u), "Authorization: "+fx.wrong(u)
	bearer := "Authorization: Bearer tok"
	const peer = "127.0.0.72"
	for _, c := range []struct {
		name, host, path string
		h                []string
	}{
		{"wrong_right", plainPW, "/admin", []string{wrong, right}},
		{"right_wrong", plainPW, "/admin", []string{right, wrong}},
		{"right_bearer", plainPW, "/admin", []string{right, bearer}},
		{"bearer_right", plainPW, "/admin", []string{bearer, right}},
		{"bearer_basic_open_route", plainPW, "/open", []string{bearer, "Authorization: Basic dGVzdDp0ZXN0"}},
		{"two_bearers_other_host", other, "/", []string{bearer, "Authorization: Bearer other"}},
	} {
		if got, body := r.rawGet(peer, c.host, c.path, c.h...); got != 400 {
			t.Errorf("%s: two Authorization lines answer %d (%q), want 400", c.name, got, clipBody([]byte(body)))
		}
	}
	// twelve more pairs of wrong ones: counted, they would lock the client
	for i := 0; i < 12; i++ {
		if got, _ := r.rawGet(peer, plainPW, "/admin", wrong, wrong); got != 400 {
			t.Fatalf("a pair of Authorization lines answers %d, want 400", got)
		}
	}
	if got := r.get("http", plainPW, "/admin", peer, "Authorization", fx.auth(u)).status; got != 200 {
		t.Errorf("after 18 requests with two Authorization lines the right password answers %d, want 200: they must not be counted for the lock", got)
	}
	if n := r.bk.count("a") + r.bk.count("b") + r.bk.count("c"); n != 1 {
		t.Errorf("the backends got %d requests, want 1 (the right password): a request with two Authorization lines reached one", n)
	}
	time.Sleep(700 * time.Millisecond) // the lines are sent every 300 ms
	for _, l := range r.lines("r-admin") {
		if l.Reason == sdk.ReasonPasswordWrong {
			t.Errorf("a line has the reason %s: two Authorization lines are no counted failure", sdk.ReasonPasswordWrong)
		}
	}
}

// --- rules2_password_plain_http ---

// groupPasswordPlainHTTP: a route with a password on a host with TLS never
// answers its 401 on port 80: 308 to HTTPS whatever the host's redirect flag
// says, with or without credentials, and no backend is reached.
func groupPasswordPlainHTTP() ruleGroup {
	fx := newAuthFix("/pw", "alice")
	right := fx.auth(fx.user(0))
	routes := func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{
			bk.route("r-root", pwHost, "", "b"),
			withAuth(bk.route("r-pw", pwHost, "/pw", "a"), fx),
		}
	}
	tbl := func(redirect bool) ruleTable {
		return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
			h := f.tlsHost(pwHost, redirect, false)
			h.Guarded, h.StripBasic = true, true
			tbl := f.table([]sdk.ProxyHost{h}, routes(bk)...)
			tbl.Auth = []sdk.ProxyAuthRecord{fx.record()}
			return tbl
		}
	}
	g := ruleGroup{tables: map[string]ruleTable{"pwplain_noredirect": tbl(false), "pwplain_redirect": tbl(true)}}
	to := func(raw string) pathrule.VectorWant {
		return pathrule.VectorWant{Status: 308, Location: "https://" + pwHost + raw}
	}
	for _, t := range []string{"pwplain_noredirect", "pwplain_redirect"} {
		g.reqs = append(g.reqs,
			rq(t+"/401_never_on_80/80", t, "http", pwHost, "/pw", to("/pw")),
			rq(t+"/credentials_never_taken_on_80/80", t, "http", pwHost, "/pw", to("/pw")).hdr("Authorization", right),
			rq(t+"/query_kept/80", t, "http", pwHost, "/pw/x?a=1", to("/pw/x?a=1")),
			rq(t+"/https_asks_the_password/443", t, "https", pwHost, "/pw", w401("r-pw")),
		)
	}
	return g
}

// --- rules2_guard_400_counted ---

// groupGuard400Counted: the 400 of the guard has the id of the route the
// cleaned path chose, is counted and logged for it with the reason
// bad_request. (A raw "#" and a path that cannot be cleaned are answered
// before any route is known and have no id.)
func groupGuard400Counted() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{"guard400": shopTable(true, false, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-0", "shop.test", "", "b"), bk.route("r-admin", "shop.test", "/admin", "a")}
	})}}
	bad := func(route string) pathrule.VectorWant { return answered(400, route, sdk.ReasonBadRequest) }
	for _, c := range []struct{ name, raw, route string }{
		{"double_slash", "//admin", "r-admin"},
		{"semicolon", "/admin;x", "r-0"}, // the segment is "admin;x": no /admin rule holds it, the root route does
		{"dot_segment", "/admin/.", "r-admin"},
		{"encoded_slash_root", "/x%2fy", "r-0"},
	} {
		g.reqs = append(g.reqs, both("guard400/"+c.name, "guard400", "shop.test", c.raw, bad(c.route))...)
	}
	// the clean spelling of the same path is served
	g.reqs = append(g.reqs, rq("guard400/clean_served/443", "guard400", "https", "shop.test", "/admin", served("r-admin", "a", "/admin")))
	return g
}

// --- rules2_zones_full ---

// caseRules2ZonesFull: more distinct clients with a counted failure than the
// proxy's table for the lock holds (20,000 /32s: the tables hold 8,000 to
// 16,000) make the status name the zone: Status.zones_full lists "authfail"
// (PROTOCOL 13.13: every zone that was full, refused or evicted at any time
// since the last status call). It does not read the counter evictions (a proxy
// that cannot count them says 0) and the next call is not asserted (a zone that
// is still full is named again).
func caseRules2ZonesFull(t *testing.T, f *pfx) {
	if testing.Short() {
		t.Skip("rules2_zones_full sends 20,000 requests (skipped under -short)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("rules2_zones_full needs Linux: 20,000 source addresses of 127.0.0.0/8")
	}
	const clients = 20000
	r := newR2(t, f, "password")
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	r.apply(r.table(plainPWTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{plainAuth(bk.route("r-admin", plainPW, "/admin", "a"), fx)}
	})))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if st, err := f.core.ProxyStatus(ctx); err != nil || len(st.ZonesFull) != 0 {
		t.Fatalf("before the flood: zones_full %v, error %v, want none", st.ZonesFull, err)
	}
	var next, bad atomic.Int64
	var wg sync.WaitGroup
	wrong := fx.wrong(u)
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= clients {
					return
				}
				resp, _, err := r.rr.exchange(t, rq("", "", "http", plainPW, "/admin", pathrule.VectorWant{}).peer(peerIP(40, i)).hdr("Authorization", wrong))
				if err != nil || resp.StatusCode != 401 {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if n := bad.Load(); n > 0 {
		t.Fatalf("%d of %d clients with a wrong password did not get 401", n, clients)
	}
	st, err := f.core.ProxyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st.ZonesFull, "authfail") {
		t.Errorf("after %d clients with a counted failure zones_full is %v, want it to name %q", clients, st.ZonesFull, "authfail")
	}
}

// --- rules2_403_not_rate_counted ---

// groupAddressNotRateCounted: a 403 counts nothing below it. /a (an address
// rule that refuses this client) and /b share one rate of 2 a minute: five
// refused requests to /a, then two to /b pass and the third is 429.
func groupAddressNotRateCounted() ruleGroup {
	shared := rid("addr403")
	g := ruleGroup{tables: map[string]ruleTable{"addr_rate": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		return f.table([]sdk.ProxyHost{plainHost(rateHost)},
			withRate(withAllow(bk.route("r-a", rateHost, "/a", "a"), "127.0.0.2/32"), shared, 2, 60),
			withRate(bk.route("r-b", rateHost, "/b", "a"), shared, 2, 60),
		)
	}}}
	win := func(q ruleVec) ruleVec { return q.win(lockWin, lockRoom()) }
	const peer = "127.0.0.81"
	g.reqs = append(g.reqs,
		win(rq("addr_rate/403_five_times/80", "addr_rate", "http", rateHost, "/a", answered(403, "r-a", sdk.ReasonAddress)).peer(peer).rep(5, "", 0)),
		win(rq("addr_rate/then_two_pass/80", "addr_rate", "http", rateHost, "/b", served("r-b", "a", "/b")).peer(peer).rep(2, "a", 1)),
		win(rq("addr_rate/third_is_429/80", "addr_rate", "http", rateHost, "/b", w429("r-b", sdk.ReasonRate)).peer(peer)),
	)
	return g
}

// guardRoute returns the id of the route whose guard 400 the vector q is, or
// "" when its 400 has no route: the host is not guarded, the path cannot be
// cleaned (a NUL, a bad escape, a path above the root), it holds a raw "#"
// (the proxy's parser or its first rule answers before any route), the guard
// does not refuse the spelling, or no route takes the cleaned path. The vectors
// file says no route for these 400s (it is shared with the core, which counts
// them as it did); a proxy that follows 13.12 counts and logs them for the
// route the cleaned path chose.
func (rr *rulesRun) guardRoute(q ruleVec) string {
	if strings.Contains(q.Raw, "#") {
		return ""
	}
	hk, ok := pathrule.HostKey(q.Host)
	if !ok {
		return ""
	}
	var host *sdk.ProxyHost
	for i, h := range rr.tbl.Hosts {
		if h.Host == hk {
			host = &rr.tbl.Hosts[i]
		}
	}
	if i := strings.IndexByte(hk, '.'); host == nil && i > 0 { // an exact host never falls through to its wildcard, but a name with none does
		for j, h := range rr.tbl.Hosts {
			if h.Host == "*"+hk[i:] {
				host = &rr.tbl.Hosts[j]
			}
		}
	}
	if host == nil || !host.Guarded {
		return ""
	}
	rawPath, _, _ := strings.Cut(q.Raw, "?")
	clean, ok := pathrule.CleanPath(rawPath)
	if !ok || !pathrule.Ambiguous(rawPath) {
		return ""
	}
	key := pathrule.Key(clean)
	best, bestID, bestExact := -1, "", false
	for _, r := range rr.tbl.Routes {
		p := strings.TrimSuffix(r.Path, "/")
		if r.Host != host.Host || !pathrule.Covers(p, r.Exact, key) || (q.Scheme == "https" && r.PlainOnly) {
			continue
		}
		if len(p) > best || (len(p) == best && r.Exact && !bestExact) {
			best, bestID, bestExact = len(p), r.ID, r.Exact
		}
	}
	return bestID
}
