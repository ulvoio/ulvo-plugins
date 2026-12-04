package sdktest

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The cases of the edge listener (protocol 0.4, PROTOCOL.md 13.14 and 14).
// They run only for a plugin whose manifest names the feature "edge"; the fake
// core then hands over a third listener, "edge", and the cases connect to it
// from a chosen source address. The address is the peer the proxy compares to
// a host's edge_peer: the loopback aliases 127.0.0.2 and 127.0.0.3 stand for
// two provider instances (Linux accepts any 127.0.0.0/8 address as a source;
// a host that does not skips these cases with the dial error).

const (
	edgeHost    = "edge.example.com"
	edgeHost2   = "edge2.example.com" // the host of the second peer
	edgeNoCert  = "edge-nocert.example.com"
	edgePlain   = "plain.example.com"  // not an edge host
	edgeWildApp = "*.wild.example.com" // a wildcard: never an edge host
	edgeWildReq = "x.wild.example.com" // a name the wildcard matches
	edgePeer1   = "127.0.0.2"
	edgePeer2   = "127.0.0.3"
	edgeStray   = "127.0.0.9" // a peer no host names
	edgeVisitor = "cf-connecting-ip"
	visitorLine = "CF-Connecting-IP: 203.0.113.7"
)

// RunProxyEdge runs the cases of the edge listener alone.
func RunProxyEdge(t *testing.T, tg ProxyTarget) {
	t.Helper()
	if !contains(tg.Manifest.Features, sdk.FeatureEdge) {
		t.Skipf("the manifest does not name the feature %q: the edge listener cases do not run", sdk.FeatureEdge)
	}
	runProxyCases(t, tg, proxyEdgeCases)
}

// ProxyEdgeCases lists the names of the cases of RunProxyEdge.
func ProxyEdgeCases() []string { return caseNames(proxyEdgeCases) }

var proxyEdgeCases = []pcase{
	{"edge_hello_declares_feature_and_listener", caseEdgeHello},
	{"edge_serves_a_host_to_its_peer", caseEdgeServes},
	{"edge_421_wrong_unknown_peer_unknown_host_wildcard", caseEdge421},
	{"edge_421_daemon_and_plain_only_routes", caseEdge421Routes},
	{"edge_visitor_header_400", caseEdgeVisitor400},
	{"edge_ipv4_mapped_address_unmapped", caseEdgeUnmapped},
	{"edge_address_set_not_appended", caseEdgeAddress},
	{"edge_allow_rule_reads_the_visitor", caseEdgeAllow},
	{"edge_is_https_no_308_hsts", caseEdgeHTTPS},
	{"edge_strip_headers_after_visitor_read", caseEdgeStrip},
	{"edge_host_is_a_tls_host_on_80_and_443", caseEdgeTLSHost},
	{"edge_parser_refusals_hold", caseEdgeParser},
	{"edge_host_with_certificate_always_308_on_80", caseEdge308WithoutTheFlag},
}

// edgeFx is the fixture of an edge case: two edge hosts (two peers), an edge
// host without a certificate, an ordinary host and a wildcard.
type edgeFx struct {
	t         *testing.T
	f         *pfx
	app, app2 *backend
}

// edgeSetup applies the standard table; tweak may change it before the apply.
func edgeSetup(t *testing.T, f *pfx, tweak func(tb *sdk.ProxyTable)) *edgeFx {
	t.Helper()
	e := &edgeFx{t: t, f: f, app: newBackend(t, "app", nil), app2: newBackend(t, "app2", nil)}
	if f.core.EdgeAddr() == "" {
		t.Fatalf("the fake core has no edge listener: the manifest must name the feature %q", sdk.FeatureEdge)
	}
	h1 := f.tlsHost(edgeHost, true, true)
	h1.EdgePeer = edgePeer1
	h2 := f.tlsHost(edgeHost2, true, true)
	h2.EdgePeer = edgePeer2
	h3 := plainHost(edgeNoCert)
	h3.RedirectHTTPS = true
	h3.EdgePeer = edgePeer1
	acme := daemonRt("r-acme", edgeHost, "/.well-known/acme-challenge/", sdk.DaemonACME)
	acme.PlainOnly = true // port 80 only
	plainOnly := rt("r-poly", edgeHost, "/plain/", e.app)
	plainOnly.PlainOnly = true
	routes := []sdk.ProxyRoute{
		rt("r-edge", edgeHost, "/", e.app),
		rt("r-edge2", edgeHost2, "/", e.app2),
		rt("r-nocert", edgeNoCert, "/", e.app),
		rt("r-plain", edgePlain, "/", e.app),
		rt("r-wild", edgeWildApp, "/", e.app),
		daemonRt("r-daemon", edgeHost, "/_d/", sdk.DaemonRegistry),
		// The "server" route is the console route: served on the edge listener
		// only when the target declares the feature "console", else 421.
		daemonRt("r-server", edgeHost, "/_s/", sdk.DaemonServer),
		acme, plainOnly,
	}
	tb := f.table([]sdk.ProxyHost{h1, h2, h3, f.tlsHost(edgePlain, false, false)}, routes...)
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor}
	tb.StripHeaders = append(append([]string{}, tb.StripHeaders...), "cf-connecting-ip", "cf-ray", "cdn-loop", "cf-ipcountry")
	if tweak != nil {
		tweak(&tb)
	}
	f.apply(tb)
	return e
}

// edgeGet builds a GET with the given raw header lines; "Connection: close"
// is added last.
func edgeGet(host, path string, lines ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, host)
	for _, l := range lines {
		b.WriteString(l + "\r\n")
	}
	b.WriteString("Connection: close\r\n\r\n")
	return b.String()
}

// send writes the payload to the edge listener from the source address peer
// and returns the status of the first answer (0: none) and everything read.
func (e *edgeFx) send(peer, payload string) (int, string) {
	e.t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(peer)}}
	c, err := d.Dial("tcp", e.f.core.EdgeAddr())
	if err != nil {
		if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EINVAL) {
			e.t.Skipf("this host cannot connect from %s: %v", peer, err)
		}
		e.t.Fatalf("connect to the edge listener from %s: %v", peer, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = io.WriteString(c, payload)
	data, _ := io.ReadAll(io.LimitReader(c, 1<<20))
	return rawStatus(string(data)), string(data)
}

// get sends a GET and returns the status.
func (e *edgeFx) get(peer, host, path string, lines ...string) int {
	e.t.Helper()
	st, _ := e.send(peer, edgeGet(host, path, lines...))
	return st
}

// refused sends the payload and expects the status want (0: any 4xx answer or
// a closed connection) and that the backend b got nothing.
func (e *edgeFx) refused(what, peer, payload string, want int, b *backend) {
	e.t.Helper()
	before := b.count()
	st, _ := e.send(peer, payload)
	if want != 0 && st != want || want == 0 && st != 0 && (st < 400 || st >= 500) {
		e.t.Errorf("%s: want %s, got %d", what, wantText(want), st)
	}
	if b.count() != before {
		e.t.Errorf("%s: the request reached the backend", what)
	}
}

func wantText(want int) string {
	if want == 0 {
		return "a 4xx answer or a closed connection"
	}
	return fmt.Sprint(want)
}

func caseEdgeHello(t *testing.T, f *pfx) {
	hs := f.core.Hellos()
	if len(hs) != 1 || !contains(hs[0].Features, sdk.FeatureEdge) || !contains(hs[0].Protocols, "0.4") {
		t.Fatalf("hello must say protocols [0.4] and the feature %q, got %+v", sdk.FeatureEdge, hs)
	}
	edgeSetup(t, f, nil)
	if got := f.core.ListenerHandoffs(); got < 1 {
		t.Errorf("the listeners were handed over %d times", got)
	}
}

func caseEdgeServes(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	if st := e.get(edgePeer1, edgeHost, "/x?q=1", visitorLine); st != 200 {
		t.Fatalf("the first peer's host: want 200, got %d", st)
	}
	if st := e.get(edgePeer2, edgeHost2, "/", visitorLine); st != 200 {
		t.Fatalf("the second peer's host: want 200, got %d", st)
	}
	if got := e.app.seen(); len(got) != 1 || got[0].Host != edgeHost || got[0].Path != "/x" || got[0].Query != "q=1" {
		t.Errorf("backend saw %+v", got)
	}
	if e.app2.count() != 1 {
		t.Errorf("the second backend got %d requests, want 1", e.app2.count())
	}
}

func caseEdge421(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	for _, c := range []struct{ what, peer, host string }{
		{"a wrong peer (the other connection's)", edgePeer2, edgeHost},
		{"a wrong peer, second host", edgePeer1, edgeHost2},
		{"an unknown peer", edgeStray, edgeHost},
		{"an unknown host", edgePeer1, "nope.example.com"},
		{"a host that is not an edge host", edgePeer1, edgePlain},
		{"a name a wildcard matches", edgePeer1, edgeWildReq},
		{"the wildcard itself", edgePeer1, edgeWildApp},
		{"the daemon's own loopback address", "127.0.0.1", edgeHost},
	} {
		// Without a visitor header: 421 comes before the header is read.
		e.refused(c.what, c.peer, edgeGet(c.host, "/"), 421, e.app)
		e.refused(c.what+", with the visitor header", c.peer, edgeGet(c.host, "/", visitorLine), 421, e.app)
	}
	e.refused("Host with a port", edgePeer1, edgeGet(edgeHost+":8443", "/"), 421, e.app)
	// An absolute-URI target whose authority carries a port: 421 or 400, never
	// served (nginx answers 421 by its host map; HAProxy's parser refuses an
	// authority that differs from Host with 400, before any rule, as on the
	// public listeners).
	{
		before := e.app.count()
		abs := fmt.Sprintf("GET http://%s:8080/ HTTP/1.1\r\nHost: %s\r\n%s\r\nConnection: close\r\n\r\n", edgeHost, edgeHost, visitorLine)
		if st, _ := e.send(edgePeer1, abs); st != 421 && st != 400 {
			t.Errorf("an absolute-URI target with a port: want 421 or 400, got %d", st)
		}
		if e.app.count() != before {
			t.Errorf("an absolute-URI target with a port reached the backend")
		}
	}
	if e.app.count()+e.app2.count() != 0 {
		t.Errorf("a refused request reached a backend")
	}
}

func caseEdge421Routes(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	for _, path := range []string{"/_d/", "/_d/x", "/.well-known/acme-challenge/token", "/plain/", "/plain/x"} {
		e.refused("route at "+path, edgePeer1, edgeGet(edgeHost, path, visitorLine), 421, e.app)
	}
	hs := f.core.Hellos()
	if len(hs) != 1 {
		t.Fatalf("want one hello, got %d", len(hs))
	}
	if contains(hs[0].Features, sdk.FeatureConsole) {
		// A target with the feature serves the "server" route here, marked.
		if st := e.get(edgePeer1, edgeHost, "/_s/", visitorLine); st != 200 || f.daemon.count() != 1 {
			t.Errorf("server route with the feature %q: status %d, the daemon got %d requests", sdk.FeatureConsole, st, f.daemon.count())
		} else if via := f.daemon.last().Header.Get(consoleViaHdr); via != sdk.ViaEdge {
			t.Errorf("server route with the feature %q: Podos-Via %q, want %q", sdk.FeatureConsole, via, sdk.ViaEdge)
		}
	} else {
		e.refused("server route without the feature "+sdk.FeatureConsole, edgePeer1, edgeGet(edgeHost, "/_s/", visitorLine), 421, e.app)
		e.refused("server route without the feature "+sdk.FeatureConsole+", below its path", edgePeer1, edgeGet(edgeHost, "/_s/x", visitorLine), 421, e.app)
		if n := len(f.daemon.seen()); n != 0 {
			t.Errorf("the daemon backend got %d requests through the edge listener", n)
		}
	}
	if st := e.get(edgePeer1, edgeHost, "/", visitorLine); st != 200 {
		t.Errorf("/: want 200, got %d", st)
	}
}

func caseEdgeVisitor400(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	for _, c := range []struct {
		what  string
		lines []string
	}{
		{"missing", nil},
		{"empty", []string{"CF-Connecting-IP:"}},
		{"doubled, the same value", []string{visitorLine, visitorLine}},
		{"doubled, another case of the name", []string{visitorLine, "Cf-Connecting-Ip: 203.0.113.8"}},
		{"a list", []string{"CF-Connecting-IP: 203.0.113.7, 198.51.100.1"}},
		{"a list without a space", []string{"CF-Connecting-IP: 203.0.113.7,198.51.100.1"}},
		{"bracketed IPv6", []string{"CF-Connecting-IP: [2001:db8::1]"}},
		{"a port", []string{"CF-Connecting-IP: 203.0.113.7:443"}},
		{"IPv6 with a port", []string{"CF-Connecting-IP: [2001:db8::1]:443"}},
		{"a zone", []string{"CF-Connecting-IP: fe80::1%eth0"}},
		{"folded", []string{"CF-Connecting-IP: 203.0.113.7\r\n 198.51.100.1"}},
		{"not an address", []string{"CF-Connecting-IP: unknown"}},
		{"a host name", []string{"CF-Connecting-IP: example.com"}},
		{"a CIDR", []string{"CF-Connecting-IP: 203.0.113.0/24"}},
		{"two addresses with a space", []string{"CF-Connecting-IP: 203.0.113.7 198.51.100.1"}},
		{"a leading zero in an octet", []string{"CF-Connecting-IP: 203.000.113.007"}},
	} {
		e.refused("visitor header "+c.what, edgePeer1, edgeGet(edgeHost, "/", c.lines...), 400, e.app)
	}
	// A value folded after an EMPTY first line: HAProxy's parser joins the
	// folds and sees one clean address, as its public listeners treat any
	// folded header (R6: the edge refuses what the public listeners refuse, no
	// more). So 400 is right, and so is a 200 that serves exactly that one
	// address as the client; nothing else (no other address, no second value).
	{
		before := e.app.count()
		st, _ := e.send(edgePeer1, edgeGet(edgeHost, "/", "CF-Connecting-IP:\r\n 203.0.113.7"))
		switch st {
		case 400:
			if e.app.count() != before {
				t.Errorf("visitor header folded after an empty line: answered 400 but the request reached the backend")
			}
		case 200:
			if e.app.count() != before+1 {
				t.Errorf("visitor header folded after an empty line: 200 but the backend got %d requests, want 1", e.app.count()-before)
			} else if got := e.app.last().Header.Get("X-Forwarded-For"); got != "203.0.113.7" {
				t.Errorf("visitor header folded after an empty line: served with the client %q, want exactly 203.0.113.7", got)
			}
		default:
			t.Errorf("visitor header folded after an empty line: want 400, or 200 with the client 203.0.113.7, got %d", st)
		}
	}
	if st := e.get(edgePeer1, edgeHost, "/", "CF-Connecting-IP: 2001:db8::1"); st != 200 {
		t.Errorf("a bare IPv6 address: want 200, got %d", st)
	}
	if got := e.app.last().Header.Get("X-Forwarded-For"); got != "2001:db8::1" {
		t.Errorf("X-Forwarded-For %q, want 2001:db8::1", got)
	}
}

func caseEdgeUnmapped(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	for _, v := range []string{"::ffff:203.0.113.9", "::FFFF:203.0.113.9", "0:0:0:0:0:ffff:203.0.113.9"} {
		if st := e.get(edgePeer1, edgeHost, "/m", "CF-Connecting-IP: "+v); st != 200 {
			t.Fatalf("%s: want 200, got %d", v, st)
		}
		if got := e.app.last().Header.Get("X-Forwarded-For"); got != "203.0.113.9" {
			t.Errorf("%s: X-Forwarded-For %q, want 203.0.113.9", v, got)
		}
	}
	waitUntil(t, 10*time.Second, "request lines", func() bool { return len(f.core.ProxyLines("r-edge")) >= 3 })
	for _, l := range f.core.ProxyLines("r-edge") {
		if l.Client != "203.0.113.9" {
			t.Errorf("request line client %q, want 203.0.113.9", l.Client)
		}
	}
}

// caseEdgeAddress: the address read is the client in X-Forwarded-For and in
// the request line. Podos-Client is not observable here: it goes only to the
// daemon backend, and the edge listener serves no to_daemon route (rule 2).
func caseEdgeAddress(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	if st := e.get(edgePeer1, edgeHost, "/a", visitorLine,
		"X-Forwarded-For: 198.51.100.1", "X-Forwarded-For: 198.51.100.2, 192.0.2.5",
		"X-Real-IP: 198.51.100.3", "Forwarded: for=198.51.100.4"); st != 200 {
		t.Fatalf("want 200, got %d", st)
	}
	h := e.app.last().Header
	if got := h.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Errorf("X-Forwarded-For %q, want exactly 203.0.113.7 (set, never appended)", got)
	}
	for _, n := range []string{"X-Real-Ip", "Forwarded"} {
		if v := h.Get(n); v != "" {
			t.Errorf("%s reached the backend: %q", n, v)
		}
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "podos-") {
			t.Errorf("the backend got the header %s", k)
		}
	}
	waitUntil(t, 10*time.Second, "the request line", func() bool { return len(f.core.ProxyLines("r-edge")) >= 1 })
	if l := f.core.ProxyLines("r-edge")[0]; l.Client != "203.0.113.7" || l.Status != 200 {
		t.Errorf("request line %+v: the client must be the visitor's address", l)
	}
}

func caseEdgeAllow(t *testing.T, f *pfx) {
	if !contains(f.core.opts.Manifest.Features, sdk.FeatureAddress) {
		t.Skipf("the plugin does not declare the feature %q", sdk.FeatureAddress)
	}
	e := edgeSetup(t, f, func(tb *sdk.ProxyTable) {
		for i := range tb.Routes {
			if tb.Routes[i].ID == "r-edge" {
				tb.Routes[i].Allow = []string{"203.0.113.0/24"}
				tb.Routes[i].AllowSet = true
				tb.Routes[i].Deny = []string{"203.0.113.66/32"}
			}
		}
	})
	for _, c := range []struct {
		ip   string
		want int
	}{{"203.0.113.7", 200}, {"198.51.100.1", 403}, {"203.0.113.66", 403}, {"::ffff:203.0.113.7", 200}, {"::ffff:198.51.100.1", 403}} {
		if st := e.get(edgePeer1, edgeHost, "/", "CF-Connecting-IP: "+c.ip); st != c.want {
			t.Errorf("visitor %s: want %d, got %d (the rule reads the visitor, not the tunnel's peer)", c.ip, c.want, st)
		}
	}
}

func caseEdgeHTTPS(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	st, raw := e.send(edgePeer1, edgeGet(edgeHost, "/s", visitorLine))
	if st != 200 {
		t.Fatalf("a host with redirect_https on the edge listener: want 200 (no 308), got %d", st)
	}
	h := e.app.last().Header
	if got := h.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto %q, want https", got)
	}
	if got := parseRaw(raw).Header.Get("Strict-Transport-Security"); got == "" {
		t.Errorf("no Strict-Transport-Security on the edge listener for a host with hsts, as on 443")
	}
	// Podos-Scheme goes only to the daemon backend, which the edge never
	// reaches: a service gets no Podos-* header.
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "podos-") {
			t.Errorf("the backend got the header %s", k)
		}
	}
	e.get(edgePeer1, edgeHost, "/s", visitorLine, "X-Forwarded-Proto: http")
	if got := e.app.last().Header.Values("X-Forwarded-Proto"); len(got) != 1 || got[0] != "https" {
		t.Errorf("X-Forwarded-Proto %q, want exactly https (the visitor's value is replaced)", got)
	}
}

func caseEdgeStrip(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	// strip_headers lists the visitor header itself: it is read first, then
	// removed with the others. A name that is not listed passes (N4).
	lines := []string{visitorLine, "CF-Ray: abc-FRA", "Cdn-Loop: cloudflare", "CF-IPCountry: DE", "True-Client-IP: 198.51.100.9", "X-Request-Id: forged", "CF-X-New: kept"}
	if st := e.get(edgePeer1, edgeHost, "/h", lines...); st != 200 {
		t.Fatalf("want 200, got %d", st)
	}
	h := e.app.last().Header
	for _, n := range []string{"Cf-Connecting-Ip", "Cf-Ray", "Cdn-Loop", "Cf-Ipcountry", "True-Client-Ip"} {
		if v := h.Get(n); v != "" {
			t.Errorf("%s reached the backend on the edge listener: %q", n, v)
		}
	}
	if got := h.Get("X-Forwarded-For"); got != "203.0.113.7" {
		t.Errorf("X-Forwarded-For %q: the visitor header must be read before it is removed", got)
	}
	if got := h.Get("X-Request-Id"); got == "forged" || got == "" {
		t.Errorf("X-Request-Id %q: the visitor's value is discarded and a new one set", got)
	}
	if got := h.Get("Cf-X-New"); got != "kept" {
		t.Errorf("an unlisted cf-* header must pass on the edge listener, got %q", got)
	}
	// The same two rules on the ordinary listeners, plain and TLS.
	for _, scheme := range []string{"http", "https"} {
		f.get(scheme, edgePlain, "/h", hdr("CF-Ray", "abc", "Cdn-Loop", "x", "CF-X-New", "kept"))
		h := e.app.last().Header
		if h.Get("Cf-Ray") != "" || h.Get("Cdn-Loop") != "" {
			t.Errorf("%s: a name of strip_headers reached the backend: %v", scheme, h)
		}
		if got := h.Get("Cf-X-New"); got != "kept" {
			t.Errorf("%s: an unlisted cf-* header must pass, got %q", scheme, got)
		}
	}
}

func caseEdgeTLSHost(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	// With a certificate: served on 443 as any TLS host, 308 on port 80.
	if a := f.get("https", edgeHost, "/t", nil); a.StatusCode != 200 {
		t.Errorf("an edge host with a certificate on 443: want 200, got %d", a.StatusCode)
	}
	if a := f.get("http", edgeHost, "/t?x=1", nil); a.StatusCode != 308 || a.Header.Get("Location") != "https://"+edgeHost+"/t?x=1" {
		t.Errorf("an edge host on port 80: want 308 to https, got %d %q", a.StatusCode, a.Header.Get("Location"))
	}
	// Without one: absent on 443, 308 on port 80.
	if _, _, err := f.handshake(edgeNoCert, 0, 0); err == nil {
		t.Errorf("an edge host without a certificate got a certificate on 443")
	}
	if a := f.get("http", edgeNoCert, "/n", nil); a.StatusCode != 308 || a.Header.Get("Location") != "https://"+edgeNoCert+"/n" {
		t.Errorf("an edge host without a certificate on port 80: want 308 to https, got %d %q", a.StatusCode, a.Header.Get("Location"))
	}
	if st := e.get(edgePeer1, edgeNoCert, "/n", visitorLine); st != 200 {
		t.Errorf("an edge host without a certificate on the edge listener: want 200, got %d", st)
	}
}

// caseEdge308WithoutTheFlag (13.14, rule 6; finding 36): a host with an
// edge_peer answers 308 on port 80 ALWAYS, also with a certificate and with
// redirect_https false; only its plain_only routes are served there.
func caseEdge308WithoutTheFlag(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, func(tb *sdk.ProxyTable) {
		for i := range tb.Hosts {
			if tb.Hosts[i].Host == edgeHost {
				tb.Hosts[i].RedirectHTTPS = false
			}
		}
	})
	before := e.app.count()
	a := f.get("http", edgeHost, "/t?x=1", nil)
	if a.StatusCode != 308 || a.Header.Get("Location") != "https://"+edgeHost+"/t?x=1" {
		t.Errorf("an edge host with a certificate and redirect_https false on port 80: want 308 to https, got %d %q", a.StatusCode, a.Header.Get("Location"))
	}
	if e.app.count() != before {
		t.Errorf("the request on port 80 reached the backend")
	}
	if a := f.get("http", edgeHost, "/plain/x", nil); a.StatusCode != 200 {
		t.Errorf("a plain_only route of an edge host on port 80: want it served (200), got %d", a.StatusCode)
	}
	if a := f.get("https", edgeHost, "/t", nil); a.StatusCode != 200 {
		t.Errorf("the same host on 443: want 200, got %d", a.StatusCode)
	}
}

// caseEdgeParser: every refusal of the parser on 80 and 443 holds on the edge
// listener (R6). Each request carries a good visitor header, so the refusal is
// the parser's. (The ordinary cases are not repeated one by one: this is the
// list of refusals of PROTOCOL.md 13.6, 13.10 and 15.)
func caseEdgeParser(t *testing.T, f *pfx) {
	e := edgeSetup(t, f, nil)
	b := e.app
	req := func(method, target string, lines ...string) string {
		var s strings.Builder
		fmt.Fprintf(&s, "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, target, edgeHost, visitorLine)
		for _, l := range lines {
			s.WriteString(l + "\r\n")
		}
		s.WriteString("Connection: close\r\n\r\n")
		return s.String()
	}
	for _, n := range []string{"Podos-Anything", "PODOS-ROUTE", "podos-client", "Podos-Request-Id"} {
		e.refused("header "+n, edgePeer1, req("GET", "/", n+": x"), 400, b)
	}
	// R6: the edge refuses what the public listeners refuse, no more and no
	// less. So this follows the public case, skip included: a plugin that
	// lists it in Skip (HAProxy lets Transfer-Encoding win) skips it here too.
	if why, skipped := f.skip["transfer_encoding_with_content_length_refused"]; skipped {
		t.Logf("Transfer-Encoding with Content-Length not checked on the edge listener, as on the public ones: %s", why)
	} else {
		e.refused("Transfer-Encoding with Content-Length", edgePeer1,
			req("POST", "/", "Transfer-Encoding: chunked", "Content-Length: 4")+"0\r\n\r\n", 0, b)
	}
	// Two DIFFERENT values, as doubled_host_refused: a doubled Host of one
	// value is no ambiguity, and HAProxy folds it (R6).
	e.refused("two Host headers", edgePeer1,
		fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nHost: %s\r\n%s\r\nConnection: close\r\n\r\n", edgeHost, "evil.example.com", visitorLine), 0, b)
	e.refused("CONNECT", edgePeer1,
		fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n%s\r\nConnection: close\r\n\r\n", edgeHost, edgeHost, visitorLine), 0, b)
	e.refused("Upgrade h2c", edgePeer1,
		req("GET", "/", "Upgrade: h2c", "Connection: Upgrade, HTTP2-Settings", "HTTP2-Settings: AAMAAABkAAQAAP__"), 0, b)
	e.refused("a URI over header_bytes", edgePeer1, req("GET", "/"+strings.Repeat("a", 40000)), 0, b)
	e.refused("a header over header_bytes", edgePeer1, req("GET", "/", "X-Big: "+strings.Repeat("a", 40000)), 0, b)
	// A header name with an underscore is dropped and the request is served.
	before := b.count()
	if st, _ := e.send(edgePeer1, req("GET", "/u", "X_Under_Score: 1")); st != 200 {
		t.Errorf("a header name with an underscore: want the request served (200), got %d", st)
	} else if b.count() != before+1 {
		t.Errorf("the request with an underscore header did not reach the backend once")
	} else {
		for k := range b.last().Header {
			if strings.Contains(k, "_") {
				t.Errorf("a header name with an underscore reached the backend: %s", k)
			}
		}
	}
}
