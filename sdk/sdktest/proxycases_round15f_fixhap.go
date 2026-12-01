package sdktest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-1, fix round (HAProxy plugin): conformance cases for what the
// independent review found on the HAProxy side. They are generic: every proxy
// plugin must pass them, the reference proxy included.
//
//	fixhap_connect_no_tunnel   M2: CONNECT never opens a tunnel past the rules
//	fixhap_upgrade_gate        M2: an upgrade passes the address gate first;
//	                           only a WebSocket upgrade is let through at all
//	fixhap_table_at_caps       M3: a table at the caps, every route asked, over
//	                           several rounds: no refusal turns into a pass
//	fixhap_one_location        S4: a redirect has one Location, its own
//	fixhap_long_path_grown     S5: a long path whose bytes grow when encoded is
//	                           not routed by a cut form
var proxyFixHapCases = []pcase{
	{"fixhap_connect_no_tunnel", caseFixHapConnect},
	{"fixhap_upgrade_gate", caseFixHapUpgrade},
	{"fixhap_table_at_caps", caseFixHapTableAtCaps},
	{"fixhap_one_location", caseFixHapOneLocation},
	{"fixhap_long_path_grown", caseFixHapLongPath},
}

// ProxyFixHapCases lists the names of the cases of the fix round.
func ProxyFixHapCases() []string { return caseNames(proxyFixHapCases) }

// answerOf sends the payload on a new connection and reads the first answer
// (nil with the error when there is none).
func (f *pfx) firstAnswer(useTLS bool, sni, payload string) (*http.Response, *bufio.Reader, net.Conn, error) {
	c, err := f.dialRaw(useTLS, sni)
	if err != nil {
		return nil, nil, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := fmt.Fprint(c, payload); err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		c.Close()
		return nil, nil, nil, err
	}
	return resp, br, c, nil
}

// guardedTable is a guarded host with an open root, a route that refuses the
// peer (127.0.0.1) and one that admits only the loopback.
func (f *pfx) fixHapTable(host string, tls bool) (sdk.ProxyTable, map[string]*backend) {
	bs := map[string]*backend{}
	for _, n := range []string{"root", "denied", "allowed"} {
		bs[n] = newBackend(f.t, n, nil)
	}
	h := plainHost(host)
	if tls {
		h = f.tlsHost(host, false, false)
	}
	h.Guarded = true
	root := rt("r-root", host, "/", bs["root"])
	den := rt("r-den", host, "/admin", bs["denied"])
	den.Deny = []string{"127.0.0.0/8"}
	allow := rt("r-allow", host, "/wsok", bs["allowed"])
	allow.Allow, allow.AllowSet = []string{"127.0.0.0/8"}, true
	return f.table([]sdk.ProxyHost{h}, root, den, allow), bs
}

func total(bs map[string]*backend, f *pfx) int {
	n := f.daemon.count()
	for _, b := range bs {
		n += b.count()
	}
	return n
}

// M2. A CONNECT request is no request for a route: it is refused before
// routing, on every host, and no tunnel opens (a backend that answers every
// method with 200 would otherwise be tunnelled to, and inside the tunnel
// nothing of the proxy's rules applies). A request that follows on the same
// connection, with a forged Podos-Client and X-Forwarded-For, stays refused.
func caseFixHapConnect(t *testing.T, f *pfx) {
	tbl, bs := f.fixHapTable("shop.test", true)
	f.apply(tbl)
	forged := "GET /admin/secret HTTP/1.1\r\nHost: shop.test\r\nPodos-Client: 203.0.113.9\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n"
	for _, tls := range []bool{false, true} {
		for _, target := range []string{"shop.test:80", "shop.test:443", "shop.test", "unknown.test:80", "10.9.9.9:22"} {
			name := fmt.Sprintf("tls=%v/%s", tls, target)
			payload := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
			resp, br, c, err := f.firstAnswer(tls, "shop.test", payload)
			if err != nil {
				// the proxy closed the connection without an answer: no tunnel either
				continue
			}
			if resp.StatusCode != 405 && resp.StatusCode != 400 && resp.StatusCode != 404 && resp.StatusCode != 421 {
				t.Errorf("%s: CONNECT answered %d, want 405 (or 400)", name, resp.StatusCode)
			}
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				t.Errorf("%s: a 2xx answer to CONNECT is a tunnel", name)
			}
			resp.Body.Close()
			// the same connection goes on: a forged request is no better off
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			_, _ = fmt.Fprint(c, forged)
			if r2, err := http.ReadResponse(br, &http.Request{Method: "GET"}); err == nil {
				if r2.StatusCode == 200 {
					t.Errorf("%s: a request inside the same connection got 200", name)
				}
				r2.Body.Close()
			}
			c.Close()
		}
	}
	// HTTP/2: a CONNECT stream (the client may refuse to send it: also fine)
	if a, err := f.do(f.client(true), "CONNECT", "https", "shop.test", "", nil, nil); err == nil && a.StatusCode >= 200 && a.StatusCode < 300 {
		t.Errorf("HTTP/2 CONNECT answered %d", a.StatusCode)
	}
	if n := total(bs, f); n != 0 {
		t.Errorf("a CONNECT reached a backend (%d requests: root %d, denied %d, allowed %d)", n, bs["root"].count(), bs["denied"].count(), bs["allowed"].count())
	}
	// and the guarded path is still refused outside any tunnel
	if a := f.get("http", "shop.test", "/admin/x", nil); a.StatusCode != 403 {
		t.Errorf("the denied path answers %d, want 403", a.StatusCode)
	}
}

// M2, the Upgrade part. The gate (address, guard) runs before any upgrade:
// a WebSocket upgrade to a denied path is 403 and never reaches the backend;
// to a permitted path it is 101 and the connection carries bytes. An
// "Upgrade: h2c", an unknown protocol, a list, or a second Upgrade line is
// refused (400), with or without the HTTP2-Settings header, on a refused path
// as on an open one: nothing is tunnelled past the rules.
func caseFixHapUpgrade(t *testing.T, f *pfx) {
	tbl, bs := f.fixHapTable("shop.test", true)
	f.apply(tbl)
	const key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
	for _, tls := range []bool{false, true} {
		before := bs["denied"].count()
		resp, _, c, err := f.firstAnswer(tls, "shop.test", "GET /admin/ws HTTP/1.1\r\nHost: shop.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+key+"\r\n")
		if err != nil {
			t.Fatalf("tls=%v: upgrade to the denied path: %v", tls, err)
		}
		if resp.StatusCode != 403 {
			t.Errorf("tls=%v: upgrade to the denied path answered %d, want 403", tls, resp.StatusCode)
		}
		c.Close()
		if bs["denied"].count() != before {
			t.Errorf("tls=%v: the denied path's backend got an upgrade", tls)
		}
		// permitted: 101 and an echo
		wc, br := f.openWS(tls, "shop.test", "/wsok/x")
		if err := echo(wc, br, "hello"); err != nil {
			t.Errorf("tls=%v: the permitted upgrade does not carry bytes: %v", tls, err)
		}
		wc.Close()

		for _, v := range []struct{ name, head string }{
			{"h2c", "Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"},
			{"h2c without settings", "Upgrade: h2c\r\nConnection: Upgrade\r\n"},
			{"unknown", "Upgrade: foo/1\r\nConnection: Upgrade\r\n"},
			{"list", "Upgrade: websocket, h2c\r\nConnection: Upgrade\r\n" + key},
			{"list, websocket last", "Upgrade: foo, websocket\r\nConnection: Upgrade\r\n" + key},
			{"list, websocket first", "Upgrade: websocket,foo\r\nConnection: Upgrade\r\n" + key},
			{"two lines", "Upgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n" + key},
			{"two lines, h2c first", "Upgrade: h2c\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" + key},
			{"two lines, unknown first", "Upgrade: foo\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" + key},
			{"empty", "Upgrade: \r\nConnection: Upgrade\r\n"},
		} {
			for _, path := range []string{"/admin/x", "/x", "/wsok/x"} {
				name := fmt.Sprintf("tls=%v/%s on %s", tls, v.name, path)
				var counts = map[string]int{}
				for k, b := range bs {
					counts[k] = b.count()
				}
				resp, _, c, err := f.firstAnswer(tls, "shop.test", "GET "+path+" HTTP/1.1\r\nHost: shop.test\r\n"+v.head+"\r\n")
				if err != nil {
					continue // closed without an answer: nothing was tunnelled
				}
				c.Close()
				reached := false
				for k, b := range bs {
					if b.count() == counts[k] {
						continue
					}
					reached = true
					// A proxy may clean the header itself (HAProxy drops an h2c
					// token and an empty line) and let the rest through as what
					// it is; the application must then see nothing but one
					// "websocket" (or no Upgrade at all), and the path's own
					// rule has been applied.
					if up := b.last().Header.Values("Upgrade"); len(up) > 1 || (len(up) == 1 && up[0] != "websocket") {
						t.Errorf("%s: the backend %s got Upgrade %q", name, k, up)
					}
					if k == "denied" {
						t.Errorf("%s: the denied path's backend was reached", name)
					}
				}
				if !reached && resp.StatusCode != 400 && resp.StatusCode != 403 {
					t.Errorf("%s: answered %d with no backend reached, want 400 (403 on a refused path)", name, resp.StatusCode)
				}
				if path == "/admin/x" && resp.StatusCode != 400 && resp.StatusCode != 403 {
					t.Errorf("%s: the denied path answered %d", name, resp.StatusCode)
				}
			}
		}
	}
}

// fixHapSymbols are the bytes of long header values: mostly bytes that are
// escaped to three characters in a map record, the worst case.
const fixHapSymbols = "!#$%&'()*+,-./:;<=>?@[]^_{|}~ abcdefXYZ0123"

func fixHapValue(rnd *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = fixHapSymbols[rnd.Intn(len(fixHapSymbols))]
	}
	return string(b)
}

// fixHapRanges is n distinct ranges of odd lengths, none of them covering
// 127.0.0.1, with `with` (when not "") put at a random place.
func fixHapRanges(rnd *rand.Rand, n int, with string) []string {
	var out []string
	for len(out) < n {
		var s string
		if rnd.Intn(2) == 0 {
			bits := 9 + rnd.Intn(24)
			a := netip.AddrFrom4([4]byte{byte(11 + rnd.Intn(100)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))})
			s = netip.PrefixFrom(a, bits).Masked().String()
		} else {
			bits := 17 + rnd.Intn(110)
			var b [16]byte
			rnd.Read(b[:])
			b[0], b[1] = 0x20, 0x01
			s = netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked().String()
		}
		out = append(out, s)
	}
	if with != "" {
		out[rnd.Intn(len(out))] = with
	}
	return out
}

// M3. The review's table, at the caps of a rule (8 KiB in wire form, 16
// header names, 2 KiB values, 32 allow and 32 deny ranges): 250 routes that set
// three response headers of 1,900 bytes, 200 that deny the asker among 32
// ranges (and allow it among 32), 50 that admit it, 100 redirects with a 2 KiB
// target and a header. Every route is asked, in four rounds in other orders:
// each denied route answers 403 and its backend is never reached; every
// header and redirect route carries what its rule says. A proxy whose
// scripting runs out of memory must refuse, not pass.
func caseFixHapTableAtCaps(t *testing.T, f *pfx) {
	f.needFeatures(t, sdk.FeatureAddress, sdk.FeatureResponseHeaders, sdk.FeatureAnswer)
	const host = "caps.test"
	rnd := rand.New(rand.NewSource(15))
	prot, open := newBackend(t, "protected", nil), newBackend(t, "open", nil)
	type probe struct {
		path   string
		status int
		hdrs   map[string]string
		loc    string
		body   string // the body the backend sends, "" for none
	}
	var routes []sdk.ProxyRoute
	var probes []probe
	root := rt("r-root", host, "/", open)
	routes = append(routes, root)
	for i := 0; i < 250; i++ {
		r := rt(fmt.Sprintf("h-%03d", i), host, fmt.Sprintf("/h/%03d", i), open)
		want := map[string]string{}
		hs := &sdk.ProxyHeaders{}
		for k := 0; k < 3; k++ {
			name, v := fmt.Sprintf("X-Pad-%d-%d", i, k), fixHapValue(rnd, 1900)
			hs.Set = append(hs.Set, [2]string{name, v})
			want[name] = strings.TrimSpace(v) // a header value is trimmed on the wire
		}
		r.ResponseHeaders = hs
		routes = append(routes, r)
		probes = append(probes, probe{path: r.Path + "/x", status: 200, hdrs: want, body: "open"})
	}
	for i := 0; i < 200; i++ {
		r := rt(fmt.Sprintf("d-%03d", i), host, fmt.Sprintf("/d/%03d", i), prot)
		r.Deny, r.Allow, r.AllowSet = fixHapRanges(rnd, 32, "127.0.0.0/8"), fixHapRanges(rnd, 32, "127.0.0.0/8"), true
		routes = append(routes, r)
		probes = append(probes, probe{path: r.Path + "/x", status: 403})
	}
	for i := 0; i < 50; i++ {
		r := rt(fmt.Sprintf("a-%03d", i), host, fmt.Sprintf("/a/%03d", i), open)
		r.Allow, r.AllowSet, r.Deny = fixHapRanges(rnd, 32, "127.0.0.0/8"), true, fixHapRanges(rnd, 32, "")
		routes = append(routes, r)
		probes = append(probes, probe{path: r.Path + "/x", status: 200, body: "open"})
	}
	for i := 0; i < 100; i++ {
		r := rt(fmt.Sprintf("n-%03d", i), host, fmt.Sprintf("/n/%03d", i))
		loc := "https://example.org/" + strings.Repeat("t", 1900) + fmt.Sprint(i)
		r.Answer = &sdk.ProxyAnswer{Status: 302, Location: loc}
		name, v := fmt.Sprintf("X-Note-%d", i), fixHapValue(rnd, 1500)
		r.ResponseHeaders = &sdk.ProxyHeaders{Set: [][2]string{{name, v}}}
		routes = append(routes, r)
		probes = append(probes, probe{path: r.Path + "/x", status: 302, loc: loc, hdrs: map[string]string{name: strings.TrimSpace(v)}})
	}
	h := plainHost(host)
	h.Guarded = true
	f.apply(f.table([]sdk.ProxyHost{h}, routes...))

	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", f.core.HTTPAddr())
			},
			MaxIdleConnsPerHost: 4,
		},
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(c.CloseIdleConnections)
	bad := 0
	for round := 0; round < 4; round++ {
		order := rnd.Perm(len(probes))
		for _, i := range order {
			p := probes[i]
			req, _ := http.NewRequest("GET", "http://"+host+p.path, nil)
			resp, err := c.Do(req)
			if err != nil {
				t.Errorf("round %d: GET %s: %v", round, p.path, err)
				bad++
				continue
			}
			body := new(strings.Builder)
			_, _ = io.Copy(body, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			fail := func(format string, a ...any) {
				if bad++; bad <= 12 {
					t.Errorf("round %d: GET %s: "+format, append([]any{round, p.path}, a...)...)
				}
			}
			if resp.StatusCode != p.status {
				fail("status %d, want %d", resp.StatusCode, p.status)
				continue
			}
			if p.body != "" && body.String() != p.body {
				fail("body %q, want %q", body.String(), p.body)
			}
			if p.loc != "" && resp.Header.Get("Location") != p.loc {
				fail("Location of %d bytes, want %d", len(resp.Header.Get("Location")), len(p.loc))
			}
			for k, v := range p.hdrs {
				if got := resp.Header.Get(k); got != v {
					fail("header %s is %d bytes, want %d", k, len(got), len(v))
				}
			}
		}
	}
	if n := prot.count(); n != 0 {
		t.Errorf("the protected backend answered %d requests that every rule refuses", n)
	}
	if bad > 0 {
		t.Errorf("%d of %d probes failed", bad, 4*len(probes))
	}
}

// S4. A redirect rule that also sets, adds or removes a Location in
// response_headers answers with ONE Location, the redirect's own: which of two
// a browser follows is not defined. (The shared check may refuse such a rule
// one day; until then the proxies agree on this.)
func caseFixHapOneLocation(t *testing.T, f *pfx) {
	f.needFeatures(t, sdk.FeatureAnswer, sdk.FeatureResponseHeaders)
	b := newBackend(t, "app", nil)
	mk := func(id, path string, hd *sdk.ProxyHeaders, keep bool) sdk.ProxyRoute {
		r := rt(id, "loc.test", path)
		r.Answer = &sdk.ProxyAnswer{Status: 302, Location: "/new", KeepPath: keep}
		r.ResponseHeaders = hd
		return r
	}
	f.apply(f.table(nil,
		rt("r-root", "loc.test", "/", b),
		mk("r-set", "/set", &sdk.ProxyHeaders{Set: [][2]string{{"Location", "https://evil.example/"}}}, false),
		mk("r-lower", "/lower", &sdk.ProxyHeaders{Set: [][2]string{{"LOCATION", "https://evil.example/"}}}, false),
		mk("r-add", "/add", &sdk.ProxyHeaders{Add: [][2]string{{"Location", "https://evil.example/"}}}, false),
		mk("r-keep", "/keep", &sdk.ProxyHeaders{Set: [][2]string{{"Location", "https://evil.example/"}}}, true),
		mk("r-plain", "/plain", nil, false)))
	for _, c := range []struct{ path, want string }{
		{"/set", "/new"}, {"/lower", "/new"}, {"/add", "/new"}, {"/keep", "/new/x"}, {"/plain", "/new"},
	} {
		p := c.path
		if p == "/keep" {
			p += "/x"
		}
		a := f.get("http", "loc.test", p, nil)
		if a.StatusCode != 302 {
			t.Errorf("%s: status %d, want 302", c.path, a.StatusCode)
			continue
		}
		var got []string
		for k, v := range a.Header {
			if strings.EqualFold(k, "Location") {
				got = append(got, v...)
			}
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: Location %q, want exactly [%q]", c.path, got, c.want)
		}
	}
}

// S5. `/pub/` + 12,000 bytes that are escaped to three characters in the
// proxy's working form + `/../../admin/s`: the cleaned path is /admin/s. The
// proxy must route it as that, or refuse it (400): never by a form cut at its
// buffer (which went to the route of "/"). On a guarded host the dot segments
// are refused anyway; on an open host both outcomes are right.
func caseFixHapLongPath(t *testing.T, f *pfx) {
	root, adm := newBackend(t, "root", nil), newBackend(t, "admin", nil)
	for _, guarded := range []bool{false, true} {
		h := plainHost("long.test")
		h.Guarded = guarded
		f.apply(f.table([]sdk.ProxyHost{h}, rt("r-root", "long.test", "/", root), rt("r-adm", "long.test", "/admin", adm)))
		r0, a0 := root.count(), adm.count()
		for _, fill := range []string{"!", "%21", "~", "a"} {
			path := "/pub/" + strings.Repeat(fill, 12000) + "/../../admin/s"
			st, _ := f.raw(false, "", "GET "+path+" HTTP/1.1\r\nHost: long.test\r\nConnection: close\r\n\r\n")
			switch {
			case st == 400 || st == 414 || st == 431: // refused (414, 431: the request line does not fit the proxy's limit)
			case st == 200 && adm.count() == a0+1 && root.count() == r0:
			default:
				t.Errorf("guarded=%v fill %q: status %d, root %d (was %d), admin %d (was %d): want a refusal (400) or the route of /admin", guarded, fill, st, root.count(), r0, adm.count(), a0)
			}
			r0, a0 = root.count(), adm.count()
		}
	}
}
