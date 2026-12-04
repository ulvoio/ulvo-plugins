package sdktest

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The cases of the origin lock (protocol 0.4, feature "lock", PROTOCOL.md 13.15
// and 14). They run only for a plugin whose manifest names the feature. A peer
// is a source address of the connection, chosen as the edge cases do: the
// loopback aliases 127.0.0.2 (inside the list) and 127.0.0.3 (outside) and the
// documentation range 2001:db8:1::/48 (inside) and 2001:db8:2::/48 (outside).
// The listeners are dual-stack where the host has IPv6, so an IPv4 peer
// arrives as an IPv4-mapped address: the proxy must unmap it.

const (
	lockHost    = "lock.example.com"   // proxied lock, TLS, redirect_https
	lockPlain   = "lock80.example.com" // proxied lock, TLS off: served on port 80
	openHost    = "open.example.com"   // proxied open, TLS
	lockFree    = "free.example.com"   // not marked, TLS
	lockFree80  = "free80.example.com" // not marked, TLS off
	lockIn      = "127.0.0.2"
	lockOut     = "127.0.0.3"
	lockIn6     = "2001:db8:1::5"
	lockOut6    = "2001:db8:2::5"
	lockVisitor = "203.0.113.7"
	lockBody403 = "403 Forbidden"
)

// RunProxyLock runs the cases of the origin lock alone.
func RunProxyLock(t *testing.T, tg ProxyTarget) {
	t.Helper()
	if !contains(tg.Manifest.Features, sdk.FeatureLock) {
		t.Skipf("the manifest does not name the feature %q: the origin lock cases do not run", sdk.FeatureLock)
	}
	runProxyCases(t, tg, proxyLockCases)
	runProxyCases(t, tg, proxyLockCases2)
}

// ProxyLockCases lists the names of the cases of RunProxyLock.
func ProxyLockCases() []string {
	return append(caseNames(proxyLockCases), caseNames(proxyLockCases2)...)
}

var proxyLockCases = []pcase{
	{"lock_hello_declares_feature", caseLockHello},
	{"lock_inside_serves_the_header_address", caseLockInside},
	{"lock_outside_403_on_443_and_80", caseLockOutside},
	{"lock_421_and_404_come_before_403", caseLockOrder},
	{"lock_open_outside_serves_the_peer", caseLockOpen},
	{"lock_visitor_header_400", caseLockVisitor400},
	{"lock_mapped_and_ipv6_peers", caseLockPeers},
	{"lock_list_change_no_reload", caseLockListChange},
	{"lock_no_sources_403_for_everybody", caseLockNoSources},
	{"lock_daemon_and_hostless_routes_keep_the_peer", caseLockP2},
	{"lock_two_visitors_one_connection", caseLockKeepAlive},
	{"lock_two_visitors_one_http2_connection", caseLockHTTP2},
	{"lock_unmarked_host_ignores_the_header", caseLockUnmarked},
	{"lock_table_refusals", caseLockRefusals},
}

type lockFx struct {
	t         *testing.T
	f         *pfx
	app, free *backend
	sources   []string
}

// lockSetup applies the standard table; tweak may change it before the apply.
func lockSetup(t *testing.T, f *pfx, tweak func(tb *sdk.ProxyTable)) *lockFx {
	t.Helper()
	l := &lockFx{t: t, f: f, app: newBackend(t, "app", nil), free: newBackend(t, "free", nil),
		sources: []string{lockIn + "/32", "2001:db8:1::/48"}}
	hs := []sdk.ProxyHost{f.tlsHost(lockHost, true, false), plainHost(lockPlain), f.tlsHost(openHost, true, false),
		f.tlsHost(lockFree, false, false), plainHost(lockFree80)}
	hs[0].Proxied, hs[1].Proxied, hs[2].Proxied = sdk.ProxiedLock, sdk.ProxiedLock, sdk.ProxiedOpen
	acme := daemonRt("r-acme", "", "/.well-known/acme-challenge/", sdk.DaemonACME)
	acme.PlainOnly = true
	rl := rt("r-lock", lockHost, "/", l.app)
	rl.AllowPlainHTTP = false              // so that port 80 redirects
	any := rt("r-any", "", "/any/", l.app) // a route of no host: it matches every host
	any.PlainOnly = true                   // and is served on port 80 only, as the proxies take it
	tb := f.table(hs,
		rl,
		rt("r-lock80", lockPlain, "/", l.app),
		rt("r-open", openHost, "/", l.app),
		rt("r-free", lockFree, "/", l.free),
		rt("r-free80", lockFree80, "/", l.free),
		any,
		acme)
	// the hostless routes are no host of the table
	tb.Hosts = removeHost(tb.Hosts, "")
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor, Sources: l.sources}
	tb.StripHeaders = append(append([]string{}, tb.StripHeaders...), "cf-connecting-ip", "cf-ray", "cdn-loop", "cf-ipcountry")
	if tweak != nil {
		tweak(&tb)
	}
	f.apply(tb)
	return l
}

func removeHost(hs []sdk.ProxyHost, name string) []sdk.ProxyHost {
	var out []sdk.ProxyHost
	for _, h := range hs {
		if h.Host != name {
			out = append(out, h)
		}
	}
	return out
}

// dial connects to the http or https listener as the peer; with TLS it takes
// the SNI given (HTTP/1.1). A peer that cannot be used here skips the case.
func (l *lockFx) dial(peer string, useTLS bool, sni string, h2 bool) net.Conn {
	l.t.Helper()
	c, err := l.dialErr(peer, useTLS, sni, h2)
	if err != nil {
		if strings.Contains(err.Error(), "unusable") || strings.Contains(err.Error(), "no IPv6") ||
			strings.Contains(err.Error(), "cannot assign") || strings.Contains(err.Error(), "invalid argument") {
			l.t.Skipf("this host cannot connect from %s: %v", peer, err)
		}
		l.t.Fatalf("connect from %s: %v", peer, err)
	}
	return c
}

func (l *lockFx) dialErr(peer string, useTLS bool, sni string, h2 bool) (net.Conn, error) {
	core := l.f.core
	addr := core.HTTPAddr()
	if useTLS {
		addr = core.HTTPSAddr()
	}
	ip := net.ParseIP(peer)
	if ip.To4() == nil {
		if !core.HasIPv6() {
			return nil, fmt.Errorf("no IPv6 here")
		}
		if err := ensurePeerRoute(netipAddr(peer)); err != nil {
			return nil, fmt.Errorf("unusable: %w", err)
		}
		addr = core.HTTPAddr6()
		if useTLS {
			addr = core.HTTPSAddr6()
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: ip}}
	c, err := d.Dial("tcp", addr)
	if err != nil || !useTLS {
		return c, err
	}
	protos := []string{"http/1.1"}
	if h2 {
		protos = []string{"h2"}
	}
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: core.CAPool(), NextProtos: protos})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

func lockGet(host, path string, lines ...string) string {
	return edgeGet(host, path, lines...)
}

// send writes one request on a new connection as the peer and returns the
// status and everything read. useTLS is "https".
func (l *lockFx) send(peer string, useTLS bool, sni, payload string) (int, string) {
	l.t.Helper()
	c := l.dial(peer, useTLS, sni, false)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = io.WriteString(c, payload)
	data, _ := io.ReadAll(io.LimitReader(c, 1<<20))
	return rawStatus(string(data)), string(data)
}

// get is a GET of host on 443 (useTLS) or 80 from the peer; the SNI is the host.
func (l *lockFx) get(peer string, useTLS bool, host, path string, lines ...string) (int, string) {
	l.t.Helper()
	return l.send(peer, useTLS, host, lockGet(host, path, lines...))
}

func bodyOf(raw string) string {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[i+4:]
	}
	return ""
}

func visitorHdr(ip string) string { return "CF-Connecting-IP: " + ip }

// noBackend checks that no backend got a request since the counts.
func (l *lockFx) counts() [3]int {
	return [3]int{l.app.count(), l.free.count(), len(l.f.daemon.seen())}
}

func (l *lockFx) untouched(what string, before [3]int) {
	l.t.Helper()
	if now := l.counts(); now != before {
		l.t.Errorf("%s: the request reached a backend (counts %v, before %v)", what, now, before)
	}
}

func caseLockHello(t *testing.T, f *pfx) {
	hs := f.core.Hellos()
	if len(hs) != 1 || !contains(hs[0].Features, sdk.FeatureLock) || !contains(hs[0].Protocols, "0.4") {
		t.Fatalf("hello must say protocols [0.4] and the feature %q, got %+v", sdk.FeatureLock, hs)
	}
	lockSetup(t, f, nil)
}

func caseLockInside(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	st, raw := l.get(lockIn, true, lockHost, "/x?q=1", visitorHdr(lockVisitor), "X-Forwarded-For: 198.51.100.1", "CF-Ray: abc", "CDN-Loop: cloudflare")
	if st != 200 {
		t.Fatalf("a peer inside on 443: want 200, got %d (%q)", st, raw)
	}
	got := l.app.last()
	if got.Host != lockHost || got.Path != "/x" || got.Query != "q=1" {
		t.Errorf("backend saw %+v", got)
	}
	if v := got.Header.Values("X-Forwarded-For"); len(v) != 1 || v[0] != lockVisitor {
		t.Errorf("X-Forwarded-For %q, want exactly %s (set, never appended)", v, lockVisitor)
	}
	if got.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("X-Forwarded-Proto %q, want https", got.Header.Get("X-Forwarded-Proto"))
	}
	for _, n := range []string{"Cf-Connecting-Ip", "Cf-Ray", "Cdn-Loop"} {
		if v := got.Header.Get(n); v != "" {
			t.Errorf("%s reached the backend: %q", n, v)
		}
	}
	waitUntil(t, 10*time.Second, "the request line", func() bool { return len(f.core.ProxyLines("r-lock")) >= 1 })
	if ln := f.core.ProxyLines("r-lock")[0]; ln.Client != lockVisitor || ln.Status != 200 {
		t.Errorf("request line %+v: the client must be the visitor's address", ln)
	}
	// Port 80: the scheme stays the listener's (plain), the redirect follows.
	if st, raw := l.get(lockIn, false, lockHost, "/r?a=b", visitorHdr(lockVisitor)); st != 308 ||
		!strings.Contains(strings.ToLower(raw), "location: https://"+lockHost+"/r?a=b") {
		t.Errorf("a peer inside on 80 for a redirect host: want 308 to https, got %d (%q)", st, raw)
	}
	// A host with TLS off: plain on 80, the header's address is the client, and
	// X-Forwarded-Proto is the listener's.
	if st, _ := l.get(lockIn, false, lockPlain, "/p", visitorHdr(lockVisitor)); st != 200 {
		t.Fatalf("a TLS-off lock host on 80, peer inside: want 200, got %d", st)
	}
	g := l.app.last()
	if v := g.Header.Get("X-Forwarded-For"); v != lockVisitor {
		t.Errorf("port 80: X-Forwarded-For %q, want %s", v, lockVisitor)
	}
	if v := g.Header.Get("X-Forwarded-Proto"); v != "http" {
		t.Errorf("port 80: X-Forwarded-Proto %q, want http (the scheme stays the listener's)", v)
	}
}

func caseLockOutside(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	before := l.counts()
	n := 0
	for _, c := range []struct {
		what    string
		tls     bool
		host    string
		lines   []string
		ordered string
	}{
		{"443, no header", true, lockHost, nil, ""},
		{"443, a good visitor header", true, lockHost, []string{visitorHdr(lockVisitor)}, ""},
		{"443, a doubled header (no 400 for an outside peer)", true, lockHost, []string{visitorHdr(lockVisitor), visitorHdr("198.51.100.1")}, ""},
		{"443, a visitor header naming an inside address", true, lockHost, []string{visitorHdr(lockIn)}, ""},
		{"80, a redirect host (no 308 for an outside peer)", false, lockHost, []string{visitorHdr(lockVisitor)}, ""},
		{"80, a TLS-off host", false, lockPlain, nil, ""},
	} {
		st, raw := l.get(lockOut, c.tls, c.host, "/secret", c.lines...)
		if st != 403 {
			t.Errorf("%s: want 403, got %d (%q)", c.what, st, raw)
			continue
		}
		n++
		if b := bodyOf(raw); b != lockBody403 {
			t.Errorf("%s: the body is %q, want the fixed %q", c.what, b, lockBody403)
		}
	}
	// The ACME route (a route of no host, to the daemon, plain only) is no way in.
	if st, _ := l.get(lockOut, false, lockHost, "/.well-known/acme-challenge/tok"); st != 403 {
		t.Errorf("the challenge route on 80 for an outside peer: want 403, got %d", st)
	}
	l.untouched("an outside peer", before)
	waitUntil(t, 10*time.Second, "the lock's request lines", func() bool {
		return len(f.core.ProxyLines("r-lock"))+len(f.core.ProxyLines("r-lock80")) >= 5
	})
	for _, id := range []string{"r-lock", "r-lock80"} {
		for _, ln := range f.core.ProxyLines(id) {
			if ln.Status != 403 || ln.Reason != sdk.ReasonOriginLock || ln.Backend != "" {
				t.Errorf("request line of %s %+v: want status 403, reason %s, no backend", id, ln, sdk.ReasonOriginLock)
			}
		}
	}
	_ = n
}

func caseLockOrder(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	before := l.counts()
	// An unknown host is 404 and a Host that differs from the SNI is 421, for
	// an outside peer as for any: the 403 comes after both.
	if st, _ := l.get(lockOut, false, "nope.example.com", "/"); st != 404 {
		t.Errorf("an unknown host on 80 for an outside peer: want 404, got %d", st)
	}
	if st, _ := l.send(lockOut, true, lockFree, lockGet(lockHost, "/")); st != 421 {
		t.Errorf("a Host that differs from the SNI for an outside peer: want 421, got %d", st)
	}
	l.untouched("404 and 421", before)
}

func caseLockOpen(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	// outside: the client is the peer; the visitor header is removed, not read
	if st, raw := l.get(lockOut, true, openHost, "/o", visitorHdr(lockVisitor)); st != 200 {
		t.Fatalf("an open host, peer outside: want 200, got %d (%q)", st, raw)
	}
	g := l.app.last()
	if v := g.Header.Values("X-Forwarded-For"); len(v) != 1 || v[0] != lockOut {
		t.Errorf("open, outside: X-Forwarded-For %q, want the peer %s", v, lockOut)
	}
	if v := g.Header.Get("Cf-Connecting-Ip"); v != "" {
		t.Errorf("open, outside: the visitor header reached the backend: %q", v)
	}
	// outside without any header: served too
	if st, _ := l.get(lockOut, true, openHost, "/o"); st != 200 {
		t.Errorf("an open host, peer outside, no header: want 200, got %d", st)
	}
	// inside: the header's address is the client
	if st, _ := l.get(lockIn, true, openHost, "/o", visitorHdr(lockVisitor)); st != 200 {
		t.Fatalf("an open host, peer inside: want 200, got %d", st)
	}
	if v := l.app.last().Header.Get("X-Forwarded-For"); v != lockVisitor {
		t.Errorf("open, inside: X-Forwarded-For %q, want %s", v, lockVisitor)
	}
	// and an inside peer without the header is refused as on a lock host
	if st, _ := l.get(lockIn, true, openHost, "/o"); st != 400 {
		t.Errorf("an open host, peer inside, no header: want 400, got %d", st)
	}
}

func caseLockVisitor400(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	before := l.counts()
	for _, c := range []struct {
		what  string
		lines []string
	}{
		{"missing", nil},
		{"empty", []string{"CF-Connecting-IP:"}},
		{"doubled, the same value", []string{visitorHdr(lockVisitor), visitorHdr(lockVisitor)}},
		{"doubled, another case of the name", []string{visitorHdr(lockVisitor), "Cf-Connecting-Ip: 203.0.113.8"}},
		{"a list", []string{"CF-Connecting-IP: 203.0.113.7, 198.51.100.1"}},
		{"bracketed IPv6", []string{"CF-Connecting-IP: [2001:db8::1]"}},
		{"a port", []string{"CF-Connecting-IP: 203.0.113.7:443"}},
		{"a zone", []string{"CF-Connecting-IP: fe80::1%eth0"}},
		{"not an address", []string{"CF-Connecting-IP: unknown"}},
		{"a CIDR", []string{"CF-Connecting-IP: 203.0.113.0/24"}},
		{"a leading zero in an octet", []string{"CF-Connecting-IP: 203.000.113.007"}},
		{"folded", []string{"CF-Connecting-IP: 203.0.113.7\r\n 198.51.100.1"}},
	} {
		if st, raw := l.get(lockIn, true, lockHost, "/", c.lines...); st != 400 {
			t.Errorf("visitor header %s: want 400, got %d (%q)", c.what, st, raw)
		}
	}
	l.untouched("a refused visitor header", before)
	if st, _ := l.get(lockIn, true, lockHost, "/", visitorHdr("2001:db8::1")); st != 200 {
		t.Errorf("a bare IPv6 visitor: want 200, got %d", st)
	}
	if v := l.app.last().Header.Get("X-Forwarded-For"); v != "2001:db8::1" {
		t.Errorf("X-Forwarded-For %q, want 2001:db8::1", v)
	}
}

func caseLockPeers(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	// An IPv4 peer reaches a dual-stack listener as ::ffff:a.b.c.d; it is
	// unmapped before the list is read (the fixture's source is 127.0.0.2/32).
	// A mapped visitor address is unmapped too.
	for _, v := range []string{"::ffff:203.0.113.9", "::FFFF:203.0.113.9", "0:0:0:0:0:ffff:203.0.113.9"} {
		if st, raw := l.get(lockIn, true, lockHost, "/m", visitorHdr(v)); st != 200 {
			t.Fatalf("visitor %s: want 200, got %d (%q)", v, st, raw)
		}
		if got := l.app.last().Header.Get("X-Forwarded-For"); got != "203.0.113.9" {
			t.Errorf("visitor %s: X-Forwarded-For %q, want 203.0.113.9", v, got)
		}
	}
	// an IPv6 peer inside and one outside, the same prefix list
	if st, _ := l.get(lockIn6, true, lockHost, "/6", visitorHdr(lockVisitor)); st != 200 {
		t.Errorf("an IPv6 peer inside: want 200, got %d", st)
	}
	if st, _ := l.get(lockOut6, true, lockHost, "/6", visitorHdr(lockVisitor)); st != 403 {
		t.Errorf("an IPv6 peer outside: want 403, got %d", st)
	}
	if st, _ := l.get(lockOut6, false, lockPlain, "/6"); st != 403 {
		t.Errorf("an IPv6 peer outside on 80: want 403, got %d", st)
	}
}

// reloads is what the status says of the proxy's process: a reload changes
// Since (nginx's master and HAProxy's process are new) or the reload counter.
func (l *lockFx) reloads() (time.Time, int) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := l.f.core.ProxyStatus(ctx)
	if err != nil {
		l.t.Fatalf("status: %v", err)
	}
	return st.Since, st.ReloadsLastHour
}

func caseLockListChange(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	if st, _ := l.get(lockIn, true, lockHost, "/", visitorHdr(lockVisitor)); st != 200 {
		t.Fatalf("before: want 200, got %d", st)
	}
	if st, _ := l.get(lockOut, true, lockHost, "/", visitorHdr(lockVisitor)); st != 403 {
		t.Fatalf("before: an outside peer: want 403, got %d", st)
	}
	since, n := l.reloads()
	logged := l.reloadsLogged()
	tb := *f.core.px.applied
	tb.Generation = 0
	tb.OperationID = ""
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor, Sources: []string{lockOut + "/32"}}
	f.apply(tb)
	if st, _ := l.get(lockOut, true, lockHost, "/", visitorHdr(lockVisitor)); st != 200 {
		t.Errorf("after the change: the new source: want 200, got %d", st)
	}
	if st, _ := l.get(lockIn, true, lockHost, "/", visitorHdr(lockVisitor)); st != 403 {
		t.Errorf("after the change: the old source: want 403, got %d", st)
	}
	if s2, n2 := l.reloads(); !s2.Equal(since) || n2 != n {
		t.Errorf("a changed list restarted the proxy (since %v then %v, reloads %d then %d)", since, s2, n, n2)
	}
	if now := l.reloadsLogged(); now != logged {
		t.Errorf("a changed list made the plugin log %d reloads, was %d", now, logged)
	}
}

// reloadsLogged counts the reloads the plugin logged, where the test build's
// stderr is there to read (-1 otherwise): nginx's SIGHUP does not change the
// status, so its log is the proof there.
func (l *lockFx) reloadsLogged() int {
	if l.f.ctlFn == nil {
		return -1
	}
	c := l.f.ctlFn(l.f.core.Dir())
	if c == nil {
		return -1
	}
	e := c.Stderr()
	return strings.Count(e, "nginx reloads") + strings.Count(e, "how=reload")
}

func caseLockNoSources(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	tb := *f.core.px.applied
	tb.Generation = 0
	tb.OperationID = ""
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor}
	f.apply(tb)
	before := l.counts()
	for _, peer := range []string{lockIn, lockOut} {
		if st, _ := l.get(peer, true, lockHost, "/", visitorHdr(lockVisitor)); st != 403 {
			t.Errorf("a lock host without sources, peer %s: want 403, got %d", peer, st)
		}
	}
	// an open host and an unmarked one are served
	if st, _ := l.get(lockOut, true, openHost, "/"); st != 200 {
		t.Errorf("an open host without sources: want 200, got %d", st)
	}
	if st, _ := l.get(lockOut, true, lockFree, "/"); st != 200 {
		t.Errorf("an unmarked host without sources: want 200, got %d", st)
	}
	if l.app.count() != before[0]+1 {
		t.Errorf("the lock host reached its backend")
	}
}

// caseLockP2: a route to the daemon and a route of no host keep the socket's
// peer as the client and as Podos-Client, on a marked host, whatever the
// visitor header says; the lock's 403 comes before them.
func caseLockP2(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	for _, c := range []struct {
		what string
		tls  bool
		host string
		path string
	}{
		{"a hostless service route on 80", false, lockPlain, "/any/x"},
		{"a hostless service route on 80, a redirect host", false, lockHost, "/any/x"},
		{"the hostless daemon route (the challenge) on 80", false, lockHost, "/.well-known/acme-challenge/tok"},
		{"the hostless daemon route (the challenge) on 80, a TLS-off host", false, lockPlain, "/.well-known/acme-challenge/tok"},
	} {
		for _, lines := range [][]string{{visitorHdr(lockVisitor)}, nil} {
			isDaemon := strings.HasPrefix(c.path, "/.well-known")
			beforeD, beforeA := len(f.daemon.seen()), l.app.count()
			if st, raw := l.get(lockIn, c.tls, c.host, c.path, lines...); st != 200 {
				t.Errorf("%s (header %v): want 200, got %d (%q)", c.what, lines != nil, st, raw)
				continue
			}
			if isDaemon {
				d := f.daemon.seen()
				if len(d) != beforeD+1 {
					t.Errorf("%s: the daemon backend got %d requests, want 1", c.what, len(d)-beforeD)
					continue
				}
				if v := d[len(d)-1].Header.Get("Podos-Client"); v != lockIn {
					t.Errorf("%s: Podos-Client %q, want the peer %s", c.what, v, lockIn)
				}
				if v := d[len(d)-1].Header.Get("X-Forwarded-For"); v != lockIn {
					t.Errorf("%s: X-Forwarded-For %q, want the peer %s", c.what, v, lockIn)
				}
			} else {
				if l.app.count() != beforeA+1 {
					t.Errorf("%s: the backend did not get the request", c.what)
					continue
				}
				if v := l.app.last().Header.Get("X-Forwarded-For"); v != lockIn {
					t.Errorf("%s: X-Forwarded-For %q, want the peer %s", c.what, v, lockIn)
				}
			}
		}
		before := l.counts()
		if st, _ := l.get(lockOut, c.tls, c.host, c.path, visitorHdr(lockVisitor)); st != 403 {
			t.Errorf("%s, peer outside: want 403, got %d", c.what, st)
		}
		l.untouched(c.what+", peer outside", before)
	}
}

// readOne reads one response of a keep-alive connection.
func readOne(t *testing.T, br *bufio.Reader, c net.Conn) *http.Response {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read a response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// caseLockKeepAlive: a tunnel of a provider reuses connections for many
// visitors; each request is judged and read for itself.
func caseLockKeepAlive(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	for _, useTLS := range []bool{true, false} {
		lock, free := lockHost, lockFree
		if !useTLS {
			lock, free = lockPlain, lockFree80
		}
		c := l.dial(lockIn, useTLS, lock, false)
		br := bufio.NewReader(c)
		visitors := []string{"203.0.113.7", "198.51.100.20", "2001:db8::77", "203.0.113.7"}
		for i, v := range visitors {
			if _, err := io.WriteString(c, fmt.Sprintf("GET /k%d HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", i, lock, visitorHdr(v))); err != nil {
				t.Fatalf("write: %v", err)
			}
			if resp := readOne(t, br, c); resp.StatusCode != 200 {
				t.Fatalf("tls=%v request %d: want 200, got %d", useTLS, i, resp.StatusCode)
			}
			if got := l.app.last().Header.Get("X-Forwarded-For"); got != v {
				t.Errorf("tls=%v request %d: X-Forwarded-For %q, want %s (each visitor as itself)", useTLS, i, got, v)
			}
		}
		// A bad request on the same connection does not leave its address behind.
		if _, err := io.WriteString(c, fmt.Sprintf("GET /bad HTTP/1.1\r\nHost: %s\r\n\r\n", lock)); err != nil {
			t.Fatalf("write: %v", err)
		}
		if resp := readOne(t, br, c); resp.StatusCode != 400 {
			t.Errorf("tls=%v a request without the header after good ones: want 400, got %d", useTLS, resp.StatusCode)
		}
		c.Close()
		if useTLS {
			continue
		}
		// On port 80 a connection can carry other hosts: an unmarked one beside
		// a lock one is judged for itself, and its header is not believed.
		c = l.dial(lockIn, false, "", false)
		br = bufio.NewReader(c)
		for i, rq := range []struct{ host, header, want string }{
			{lock, "203.0.113.7", "203.0.113.7"}, {free, "198.51.100.1", lockIn}, {lock, "198.51.100.2", "198.51.100.2"},
		} {
			if _, err := io.WriteString(c, fmt.Sprintf("GET /m%d HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", i, rq.host, visitorHdr(rq.header))); err != nil {
				t.Fatalf("write: %v", err)
			}
			if resp := readOne(t, br, c); resp.StatusCode != 200 {
				t.Fatalf("mixed request %d: want 200, got %d", i, resp.StatusCode)
			}
			b := l.app
			if rq.host == free {
				b = l.free
			}
			if got := b.last().Header.Get("X-Forwarded-For"); got != rq.want {
				t.Errorf("mixed request %d (%s): X-Forwarded-For %q, want %s", i, rq.host, got, rq.want)
			}
		}
		c.Close()
	}
	// An outside peer on one connection: every request is its own 403.
	c := l.dial(lockOut, false, "", false)
	defer c.Close()
	br := bufio.NewReader(c)
	for i := 0; i < 3; i++ {
		if _, err := io.WriteString(c, fmt.Sprintf("GET /o%d HTTP/1.1\r\nHost: %s\r\n%s\r\n\r\n", i, lockPlain, visitorHdr(lockVisitor))); err != nil {
			t.Fatalf("write: %v", err)
		}
		if resp := readOne(t, br, c); resp.StatusCode != 403 {
			t.Errorf("an outside peer, request %d on one connection: want 403, got %d", i, resp.StatusCode)
		}
	}
}

// caseLockHTTP2: two visitors on one HTTP/2 connection, each seen as itself.
func caseLockHTTP2(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	for _, peer := range []string{lockIn, lockOut} {
		var dials atomic.Int32
		tr := &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return l.dialErr(peer, true, lockHost, true)
			},
			ForceAttemptHTTP2: true,
		}
		cl := &http.Client{Transport: tr, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for i, v := range []string{"203.0.113.7", "198.51.100.20", "203.0.113.7"} {
			req, _ := http.NewRequest("GET", fmt.Sprintf("https://%s/h%d", lockHost, i), nil)
			req.Header.Set("CF-Connecting-IP", v)
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatalf("peer %s request %d: %v", peer, i, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			want := 200
			if peer == lockOut {
				want = 403
			}
			if resp.StatusCode != want || resp.ProtoMajor != 2 {
				t.Fatalf("peer %s request %d: want %d over HTTP/2, got %d over %s", peer, i, want, resp.StatusCode, resp.Proto)
			}
			if peer == lockIn {
				if got := l.app.last().Header.Get("X-Forwarded-For"); got != v {
					t.Errorf("request %d on one HTTP/2 connection: X-Forwarded-For %q, want %s", i, got, v)
				}
			}
		}
		if n := dials.Load(); n != 1 {
			t.Errorf("peer %s: %d connections, want one HTTP/2 connection for all the requests", peer, n)
		}
		tr.CloseIdleConnections()
	}
}

func caseLockUnmarked(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	for _, peer := range []string{lockIn, lockOut} {
		if st, raw := l.get(peer, true, lockFree, "/u", visitorHdr(lockVisitor), "CF-Ray: x"); st != 200 {
			t.Fatalf("an unmarked host, peer %s: want 200, got %d (%q)", peer, st, raw)
		}
		g := l.free.last()
		if v := g.Header.Values("X-Forwarded-For"); len(v) != 1 || v[0] != peer {
			t.Errorf("peer %s: X-Forwarded-For %q, want the peer: the header is not believed", peer, v)
		}
		if g.Header.Get("Cf-Connecting-Ip") != "" || g.Header.Get("Cf-Ray") != "" {
			t.Errorf("peer %s: the Cloudflare headers reached the backend", peer)
		}
	}
	waitUntil(t, 10*time.Second, "the request lines", func() bool { return len(f.core.ProxyLines("r-free")) >= 2 })
	for _, ln := range f.core.ProxyLines("r-free") {
		if ln.Client != lockIn && ln.Client != lockOut {
			t.Errorf("request line client %q: an unmarked host's client is the peer", ln.Client)
		}
	}
}

// caseLockRefusals: the whole table is refused (the one in force stays) for
// what 13.15 lists.
func caseLockRefusals(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	good := *f.core.px.applied
	many := make([]string, sdk.MaxSources+1)
	for i := range many {
		many[i] = fmt.Sprintf("198.51.%d.0/24", i)
	}
	for _, c := range []struct {
		what  string
		tweak func(tb *sdk.ProxyTable)
	}{
		{"65 sources", func(tb *sdk.ProxyTable) { tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor, Sources: many} }},
		{"a source that is no prefix", func(tb *sdk.ProxyTable) {
			tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor, Sources: []string{"198.51.100.0"}}
		}},
		{"a proxied value outside the two", func(tb *sdk.ProxyTable) { tb.Hosts[0].Proxied = "maybe" }},
		{"a proxied host with a route to the daemon", func(tb *sdk.ProxyTable) {
			tb.Routes = append(tb.Routes, daemonRt("r-bad", lockHost, "/_d/", sdk.DaemonServer))
		}},
	} {
		tb := good
		tb.Generation, tb.OperationID = 0, ""
		tb.Hosts = append([]sdk.ProxyHost{}, good.Hosts...)
		tb.Routes = append([]sdk.ProxyRoute{}, good.Routes...)
		c.tweak(&tb)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err := f.core.ProxyApply(ctx, tb)
		cancel()
		if err == nil {
			t.Errorf("%s: the table was accepted", c.what)
		}
		// the table in force still serves, and still locks
		if st, _ := l.get(lockIn, true, lockHost, "/", visitorHdr(lockVisitor)); st != 200 {
			t.Errorf("%s: after the refusal an inside peer: want 200, got %d", c.what, st)
		}
		if st, _ := l.get(lockOut, true, lockHost, "/", visitorHdr(lockVisitor)); st != 403 {
			t.Errorf("%s: after the refusal an outside peer: want 403, got %d", c.what, st)
		}
	}
}

func netipAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}
