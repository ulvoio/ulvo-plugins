package sdktest

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Cases of the fix round of 15f-1 (the independent review's findings M1, M5,
// M6, S1, S2, S3 as they were shown on nginx). Each is generic: both proxies
// must pass it. They are listed in proxyConformanceCases.

// fragmentTable is shop.test (TLS on, guarded) and open.test (TLS on, not
// guarded): the first with an open "/" (backend a) and "/admin" refused to the
// tester's own address (backend b).
func (f *pfx) fragmentTable(a, b, c *backend) sdk.ProxyTable {
	shop := f.tlsHost("shop.test", false, false)
	shop.Guarded = true
	adm := rt("r-adm", "shop.test", "/admin", b)
	adm.Deny = []string{"127.0.0.0/8"}
	return f.table([]sdk.ProxyHost{shop, f.tlsHost("open.test", false, false)},
		rt("r-0", "shop.test", "/", a), adm, rt("r-open", "open.test", "/", c))
}

// caseRawFragment400: a raw "#" in the request target is answered 400 on every
// host, guarded or not, over HTTP/1.1 and HTTP/2 (M1). A visitor's client never
// sends a fragment; an application that cuts one would serve "/admin" to a
// refused address for "/admin#x". No backend sees any of them.
func caseRawFragment400(t *testing.T, f *pfx) {
	f.needFeatures(t, "guard", "address")
	a, b, c := newBackend(t, "a", nil), newBackend(t, "b", nil), newBackend(t, "c", nil)
	f.apply(f.fragmentTable(a, b, c))
	// the table works: the refused path is 403, an open one 200
	if st, _ := f.raw(false, "", "GET /admin HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n"); st != 403 {
		t.Fatalf("control: GET /admin on the guarded host: want 403, got %d", st)
	}
	if st, _ := f.raw(false, "", "GET /ok HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n"); st != 200 {
		t.Fatalf("control: GET /ok on the guarded host: want 200, got %d", st)
	}
	base := a.count() + b.count() + c.count()
	paths := []string{"/admin#", "/admin#x", "/x#/../admin", "/admin?a#b", "/ok#frag", "/#", "/ok?q=1#"}
	for _, host := range []string{"shop.test", "open.test"} {
		for _, p := range paths {
			for _, tls := range []bool{false, true} {
				sni := ""
				if tls {
					sni = host
				}
				st, _ := f.raw(tls, sni, "GET "+p+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
				if st != 400 {
					t.Errorf("HTTP/1.1 (tls=%v) %s GET %s: want 400, got %d", tls, host, p, st)
				}
			}
		}
	}
	cl := f.client(true)
	cl.Timeout = 5 * time.Second
	for _, host := range []string{"shop.test", "open.test"} {
		for _, p := range paths {
			// A body that cannot be replayed (no GetBody): Go's HTTP/2 client
			// retries a GET after a PROTOCOL_ERROR reset (golang/go#47635)
			// until its timeout, which would hide an immediate reset (HAProxy's
			// parser resets a stream with a raw # in :path) behind a timeout.
			req, _ := http.NewRequest("POST", "https://"+host+"/", io.NopCloser(strings.NewReader("x")))
			req.URL = &url.URL{Scheme: "https", Host: host, Opaque: p}
			t0 := time.Now()
			resp, err := cl.Do(req)
			if err != nil {
				// a refusal that resets the stream is as closed as a 400, but at once
				if d := time.Since(t0); d > 3*time.Second {
					t.Errorf("HTTP/2 %s POST %s: no answer for %v (%v)", host, p, d.Round(time.Millisecond), err)
				}
				continue
			}
			resp.Body.Close()
			if resp.ProtoMajor != 2 {
				t.Errorf("HTTP/2 was not negotiated (got %s)", resp.Proto)
			} else if resp.StatusCode != 400 {
				t.Errorf("HTTP/2 %s POST %s: want 400 or a reset, got %d", host, p, resp.StatusCode)
			}
		}
	}
	if got := a.count() + b.count() + c.count(); got != base {
		t.Errorf("a request with a raw # reached a backend (%d requests)", got-base)
	}
}

// caseTableChangeNeverOpens: a change of the table never opens a path (M4, M5).
// "/admin" is refused to the tester (127.0.0.1) in both tables of a pair, and
// the table changes back and forth while four visitors ask for it without a
// pause: not one request may reach a backend. The pairs are the shapes that
// change the keys of a route: exact and prefix, and a sub-rule that goes
// and comes back. The table has 300 other routes, so that an apply takes time.
func caseTableChangeNeverOpens(t *testing.T, f *pfx) {
	f.needFeatures(t, "guard", "address", "exact")
	a, b := newBackend(t, "a", nil), newBackend(t, "b", nil)
	deny := []string{"127.0.0.0/8"}
	build := func(admin, sub string) sdk.ProxyTable {
		var routes []sdk.ProxyRoute
		routes = append(routes, rt("r-0", "shop.test", "/", a))
		for i := 0; i < 300; i++ {
			routes = append(routes, rt(fmt.Sprintf("r-f%03d", i), "shop.test", fmt.Sprintf("/f%03d", i), a))
		}
		switch admin {
		case "prefix":
			r := rt("r-adm", "shop.test", "/admin", b)
			r.Deny = deny
			routes = append(routes, r)
		case "exact":
			r := rt("r-adm-x", "shop.test", "/admin", b)
			r.Deny, r.Exact = deny, true
			routes = append(routes, r)
		}
		if sub == "sub" {
			r := rt("r-sub", "shop.test", "/admin/sub", b)
			r.Deny = deny
			routes = append(routes, r)
		}
		h := plainHost("shop.test")
		h.Guarded = true
		return f.table([]sdk.ProxyHost{h}, routes...)
	}
	pairs := []struct {
		name   string
		x, y   sdk.ProxyTable
		probes []string
	}{
		{"exact_prefix", build("exact", ""), build("prefix", ""), []string{"/admin"}},
		{"sub_rule", build("prefix", "sub"), build("prefix", ""), []string{"/admin/sub/x", "/admin"}},
	}
	f.apply(pairs[0].x)
	const changes, limit = 150, 45 * time.Second
	for _, pr := range pairs {
		f.apply(pr.x)
		base := a.count() + b.count()
		var stop atomic.Bool
		var reqs, bad, other atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", f.core.HTTPAddr())
				}, MaxIdleConnsPerHost: 2}
				defer tr.CloseIdleConnections()
				cl := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				for i := w; !stop.Load(); i++ {
					req, _ := http.NewRequest("GET", "http://shop.test"+pr.probes[i%len(pr.probes)], nil)
					resp, err := cl.Do(req)
					if err != nil {
						other.Add(1)
						continue
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					reqs.Add(1)
					switch {
					case resp.StatusCode == 403:
					case resp.StatusCode/100 == 2:
						bad.Add(1)
					default:
						other.Add(1)
					}
				}
			}(w)
		}
		start := time.Now()
		n := 0
		for ; n < changes && time.Since(start) < limit; n++ {
			if n%2 == 0 {
				f.apply(pr.y)
			} else {
				f.apply(pr.x)
			}
		}
		stop.Store(true)
		wg.Wait()
		opened := a.count() + b.count() - base
		// the backends never get a request of the path: not a 200 and not a request
		for _, s := range a.seen() {
			if strings.HasPrefix(s.Path, "/admin") {
				t.Errorf("%s: a request for %s reached backend a (the backend of /)", pr.name, s.Path)
				break
			}
		}
		for _, s := range b.seen() {
			if strings.HasPrefix(s.Path, "/admin") {
				t.Errorf("%s: a request for %s reached backend b", pr.name, s.Path)
				break
			}
		}
		t.Logf("%s: %d changes in %v, %d requests, %d answered 2xx, %d other than 403, %d reached a backend",
			pr.name, n, time.Since(start).Round(time.Millisecond), reqs.Load(), bad.Load(), other.Load(), opened)
		if bad.Load() > 0 || opened > 0 {
			t.Errorf("%s: %d of %d requests for a refused path were answered by a backend during %d table changes", pr.name, max(bad.Load(), int64(opened)), reqs.Load(), n)
		}
		if n < 20 || reqs.Load() < 200 {
			t.Errorf("%s: too little proof: %d changes, %d requests", pr.name, n, reqs.Load())
		}
	}
}

// longPath is n segments "/a" (2n bytes).
func longPath(n int) string { return strings.Repeat("/a", n) }

// caseLongPathBounded: one long path does not cost the proxy a second (M6). A
// path of 30,000 bytes (15,000 segments) is answered at once, whatever the
// answer is (served by the route of "/", or refused with 400 or 414), a second
// visitor is not kept waiting meanwhile, and the longest prefix still wins for a
// path that is deeper than every route.
func caseLongPathBounded(t *testing.T, f *pfx) {
	f.needFeatures(t, "guard", "address", "exact")
	root, deep, exact := newBackend(t, "root", nil), newBackend(t, "deep", nil), newBackend(t, "exact", nil)
	open := plainHost("deep.test")
	guarded := plainHost("deepg.test")
	guarded.Guarded = true
	adm := rt("r-adm", "deepg.test", "/admin", root)
	adm.Deny = []string{"127.0.0.0/8"}
	ex := rt("r-ex", "deep.test", "/e/f", exact)
	ex.Exact = true
	f.apply(f.table([]sdk.ProxyHost{open, guarded},
		rt("r-0", "deep.test", "/", root), rt("r-deep", "deep.test", "/a/b/c", deep), ex,
		rt("r-g0", "deepg.test", "/", root), adm))

	get := func(host, path string) (int, string) {
		st, raw := f.rawFor(10*time.Second, false, "", "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
		body := raw
		if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
			body = raw[i+4:]
		}
		return st, body
	}
	// the longest prefix wins for paths deeper than any route, and an exact route only for its own path
	for _, c := range []struct{ path, want string }{
		{"/a/b/c" + longPath(700), "deep"}, {"/a/b/x" + longPath(700), "root"}, {"/a/b/c/d/e/f/g/h", "deep"},
		{"/e/f", "exact"}, {"/e/f/g", "root"}, {"/e/f" + longPath(700), "root"}, {longPath(700), "root"},
	} {
		if st, body := get("deep.test", c.path); st != 200 || body != c.want {
			t.Errorf("GET %.30s (%d bytes): got %d %q, want 200 %q", c.path, len(c.path), st, body, c.want)
		}
	}
	// a second visitor's latency while long paths are being asked for
	var stop atomic.Bool
	var worst atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			t0 := time.Now()
			get("deep.test", "/small")
			if d := time.Since(t0).Milliseconds(); d > worst.Load() {
				worst.Store(d)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	path := longPath(15000)
	for _, host := range []string{"deep.test", "deepg.test"} {
		var slowest time.Duration
		for i := 0; i < 10; i++ {
			t0 := time.Now()
			st, _ := get(host, path)
			d := time.Since(t0)
			if d > slowest {
				slowest = d
			}
			if st != 200 && st != 400 && st != 414 {
				t.Errorf("%s: a path of %d bytes: want 200, 400 or 414, got %d", host, len(path), st)
			}
			if st == 403 {
				t.Errorf("%s: a path of %d bytes was refused as an address", host, len(path))
			}
		}
		t.Logf("%s: 10 requests of %d bytes, the slowest %v", host, len(path), slowest.Round(time.Millisecond))
		if slowest > 300*time.Millisecond {
			t.Errorf("%s: a path of %d bytes took %v; the proxy must not spend more than 300 ms on one", host, len(path), slowest)
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("a second visitor waited at most %d ms", worst.Load())
	if worst.Load() > 300 {
		t.Errorf("a second visitor waited %d ms behind the long paths; at most 300", worst.Load())
	}
}

// caseBackendAccelHeadersIgnored: the X-Accel-* headers of a backend are
// nginx's own protocol (S1): a backend must not be able to send nginx to an
// internal location or throttle itself. Every answer is the backend's own,
// from ONE request of the backend, whatever the header says.
func caseBackendAccelHeadersIgnored(t *testing.T, f *pfx) {
	body := strings.Repeat("a", 4096)
	variants := [][2]string{
		{"X-Accel-Redirect", "/.podos-tier/0_0"}, {"X-Accel-Redirect", "/.podos-act/403"}, {"X-Accel-Redirect", "@n0_1"},
		{"X-Accel-Redirect", "/x"}, {"X-Accel-Limit-Rate", "1"}, {"X-Accel-Expires", "1"}, {"X-Accel-Charset", "koi8-r"},
	}
	var cur atomic.Value
	cur.Store([2]string{})
	be := newBackend(t, "accel", func(w http.ResponseWriter, r *http.Request) {
		v := cur.Load().([2]string)
		w.Header().Set(v[0], v[1])
		_, _ = io.WriteString(w, body)
	})
	f.apply(f.table(nil, rt("r-1", "app.example.com", "/", be)))
	for _, v := range variants {
		cur.Store(v)
		before := be.count()
		t0 := time.Now()
		a := f.get("http", "app.example.com", "/x", nil)
		if a.StatusCode != 200 || string(a.Body) != body {
			t.Errorf("%s: %s: got %d with %d bytes, want the backend's own 200 with %d", v[0], v[1], a.StatusCode, len(a.Body), len(body))
		}
		if n := be.count() - before; n != 1 {
			t.Errorf("%s: %s: the backend got %d requests, want 1", v[0], v[1], n)
		}
		if d := time.Since(t0); d > 3*time.Second {
			t.Errorf("%s: %s: the answer took %v", v[0], v[1], d)
		}
	}
}

// caseQueryHighBytes: bytes above 0x7F in the query reach the backend, and the
// Location of a keep_path redirect, as they were sent, on a rewrite route (S2).
// A proxy may refuse such a request with 400 (it then never reaches the
// backend); it may not change the bytes.
func caseQueryHighBytes(t *testing.T, f *pfx) {
	f.needFeatures(t, "rewrite", "answer")
	var mu sync.Mutex
	var uris []string
	be := newBackend(t, "b", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.RequestURI)
		mu.Unlock()
		_, _ = io.WriteString(w, "b")
	})
	rw := rt("r-rw", "rw.test", "/rw", be)
	rw.Rewrite = "/bubu"
	red := rt("r-old", "rw.test", "/old")
	red.Answer = &sdk.ProxyAnswer{Status: 302, Location: "https://example.com/new", KeepPath: true}
	f.apply(f.table(nil, rw, red, rt("r-0", "rw.test", "/", be)))
	for _, q := range []string{"q=\xc3\xa9&r=\xff", "q=\xe2\x82\xac", "a=%C3%A9&b=\x80"} {
		for _, c := range []struct{ target, wantURI, wantLoc string }{
			{"/rw/x?" + q, "/bubu/x?" + q, ""},
			{"/old/x?" + q, "", "https://example.com/new/x?" + q},
			{"/plain?" + q, "/plain?" + q, ""},
		} {
			mu.Lock()
			uris = nil
			mu.Unlock()
			st, raw := f.raw(false, "", "GET "+c.target+" HTTP/1.1\r\nHost: rw.test\r\nConnection: close\r\n\r\n")
			mu.Lock()
			got := append([]string(nil), uris...)
			mu.Unlock()
			if st == 400 {
				if len(got) != 0 {
					t.Errorf("GET %q: 400, yet the backend got %q", c.target, got)
				}
				continue
			}
			if c.wantLoc != "" {
				if loc := headerLine(raw, "Location"); loc != c.wantLoc {
					t.Errorf("GET %q: Location %q, want %q", c.target, loc, c.wantLoc)
				}
				continue
			}
			if st != 200 || len(got) != 1 || got[0] != c.wantURI {
				t.Errorf("GET %q: status %d, the backend got %q, want %q", c.target, st, got, c.wantURI)
			}
		}
	}
}

// headerLine is the value of the first header line of a raw answer ("" none).
func headerLine(raw, name string) string {
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	for _, l := range strings.Split(head, "\r\n")[1:] {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// caseDefaultHeaderOnce: a header the rule sets, adds or removes is sent once
// with the rule's value, or not at all, on the rule's own answer and on a
// proxied route, whether or not the table lists it in no_default_headers
// (S3). The route records here carry no no_default_headers on purpose: the
// plugin works out which defaults the rule named.
func caseDefaultHeaderOnce(t *testing.T, f *pfx) {
	f.needFeatures(t, "answer", "response_headers")
	be := newBackend(t, "b", nil)
	names := []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy", "Permissions-Policy"}
	var set [][2]string
	for _, n := range names {
		set = append(set, [2]string{n, "rule-" + strings.ToLower(n)})
	}
	ans := rt("r-ans", "h.test", "/ans", be)
	ans.Answer = &sdk.ProxyAnswer{Status: 302, Location: "/new"}
	ans.ResponseHeaders = &sdk.ProxyHeaders{Set: set}
	prx := rt("r-prx", "h.test", "/prx", be)
	prx.ResponseHeaders = &sdk.ProxyHeaders{Set: set}
	add := rt("r-add", "h.test", "/add", be)
	add.Answer = &sdk.ProxyAnswer{Status: 410}
	add.ResponseHeaders = &sdk.ProxyHeaders{Add: [][2]string{{"X-Content-Type-Options", "added"}}, Remove: []string{"X-Frame-Options"}}
	// this one is as the core sends it: with the names the rule changed
	add.NoDefaultHeaders = []string{"x-content-type-options", "x-frame-options"}
	f.apply(f.table(nil, ans, prx, add, rt("r-0", "h.test", "/", be)))
	for _, p := range []string{"/ans", "/prx"} {
		st, raw := f.raw(false, "", "GET "+p+" HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
		if st == 0 {
			t.Fatalf("GET %s: no answer", p)
		}
		r := parseRaw(raw)
		for _, n := range names {
			if got, want := r.Header.Values(n), []string{"rule-" + strings.ToLower(n)}; len(got) != 1 || got[0] != want[0] {
				t.Errorf("GET %s: %s is %q, want exactly %q", p, n, got, want)
			}
		}
	}
	_, raw := f.raw(false, "", "GET /add HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
	r := parseRaw(raw)
	if got := r.Header.Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "added" {
		t.Errorf("GET /add: X-Content-Type-Options is %q, want exactly [added]", got)
	}
	if got := r.Header.Values("X-Frame-Options"); len(got) != 0 {
		t.Errorf("GET /add: X-Frame-Options is %q, the rule removed it", got)
	}
	// a route that names nothing keeps every default, once
	_, raw = f.raw(false, "", "GET /plain HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
	if got := parseRaw(raw).Header.Values("X-Frame-Options"); len(got) != 1 || got[0] != "SAMEORIGIN" {
		t.Errorf("GET /plain: X-Frame-Options is %q, want exactly [SAMEORIGIN]", got)
	}
}
