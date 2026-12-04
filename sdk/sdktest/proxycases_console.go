package sdktest

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The group "console" (round 14d, PROTOCOL.md 13.16): the one daemon route the
// edge listener serves, for a proxy whose manifest names the feature "console".
// The fake daemon backend records every header it gets.

const (
	consoleHost    = "console.example.com"      // an edge host with the daemon's server route
	consoleUnmark  = "server-plain.example.com" // a server route, but not an edge host
	consoleReg     = "registry-edge.example.com"
	consoleToken   = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJhdWQiOlsiYSJdfQ.c2lnbmF0dXJl-_x"
	consoleAssert  = "Cf-Access-Jwt-Assertion"
	consoleViaHdr  = "Podos-Via"
	consoleAccHdr  = "Podos-Access"
	consoleVisitor = "203.0.113.9"
)

// RunProxyConsole runs the cases of the console route alone.
func RunProxyConsole(t *testing.T, tg ProxyTarget) {
	t.Helper()
	if !contains(tg.Manifest.Features, sdk.FeatureConsole) {
		t.Skipf("the manifest does not name the feature %q: the console cases do not run", sdk.FeatureConsole)
	}
	runProxyCases(t, tg, proxyConsoleCases)
}

// ProxyConsoleCases lists the names of the cases of RunProxyConsole.
func ProxyConsoleCases() []string { return caseNames(proxyConsoleCases) }

var proxyConsoleCases = []pcase{
	{"console_hello_declares_feature", caseConsoleHello},
	{"console_edge_peer_reaches_the_daemon_with_the_token", caseConsoleServes},
	{"console_no_token_no_access_header", caseConsoleNoToken},
	{"console_wrong_peer_421", caseConsoleWrongPeer},
	{"console_public_listeners_never_send_the_headers", caseConsolePublic},
	{"console_two_assertion_lines_400", caseConsoleTwoLines},
	{"console_client_via_and_access_400", caseConsoleClientHeaders},
	{"console_only_the_marked_server_route", caseConsoleOnlyServer},
	{"console_websocket_upgrade_passes", caseConsoleWebSocket},
}

func consoleSetup(t *testing.T, f *pfx) *edgeFx {
	t.Helper()
	e := &edgeFx{t: t, f: f, app: newBackend(t, "app", nil), app2: newBackend(t, "app2", nil)}
	if f.core.EdgeAddr() == "" {
		t.Fatalf("the fake core has no edge listener: the manifest must name the feature %q", sdk.FeatureEdge)
	}
	h1 := f.tlsHost(consoleHost, true, true)
	h1.EdgePeer = edgePeer1
	h2 := f.tlsHost(consoleReg, true, true)
	h2.EdgePeer = edgePeer1
	acme := daemonRt("r-acme", consoleHost, "/.well-known/acme-challenge/", sdk.DaemonACME)
	acme.PlainOnly = true
	tb := f.table([]sdk.ProxyHost{h1, h2, f.tlsHost(consoleUnmark, false, false)},
		daemonRt("r-console", consoleHost, "/", sdk.DaemonServer),
		daemonRt("r-note", consoleHost, "/.notice/", sdk.DaemonNotice),
		daemonRt("r-reg", consoleReg, "/", sdk.DaemonRegistry),
		daemonRt("r-plain", consoleUnmark, "/", sdk.DaemonServer),
		acme)
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: edgeVisitor}
	tb.StripHeaders = append(append([]string{}, tb.StripHeaders...), "cf-connecting-ip", "cf-ray", "cdn-loop", "cf-ipcountry", "cf-access-jwt-assertion")
	f.apply(tb)
	return e
}

var consoleVisitorLine = "CF-Connecting-IP: " + consoleVisitor

func caseConsoleHello(t *testing.T, f *pfx) {
	hs := f.core.Hellos()
	if len(hs) != 1 || !contains(hs[0].Features, sdk.FeatureConsole) || !contains(hs[0].Features, sdk.FeatureEdge) {
		t.Fatalf("hello must say the features %q and %q, got %+v", sdk.FeatureEdge, sdk.FeatureConsole, hs)
	}
}

func caseConsoleServes(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	st, _ := e.send(edgePeer1, edgeGet(consoleHost, "/x?q=1", consoleVisitorLine, consoleAssert+": "+consoleToken, "Cf-Ray: abc"))
	if st != 200 || f.daemon.count() != 1 {
		t.Fatalf("the console route: status %d, the daemon got %d requests", st, f.daemon.count())
	}
	s := f.daemon.last()
	h := s.Header
	if h.Get("Podos-Route") != "server" || h.Get("Podos-Client") != consoleVisitor || h.Get("Podos-Scheme") != "https" || h.Get("Podos-Request-Id") == "" {
		t.Errorf("the four headers: Podos-Route=%q Podos-Client=%q Podos-Scheme=%q Podos-Request-Id=%q",
			h.Get("Podos-Route"), h.Get("Podos-Client"), h.Get("Podos-Scheme"), h.Get("Podos-Request-Id"))
	}
	if len(h[consoleViaHdr]) != 1 || h.Get(consoleViaHdr) != sdk.ViaEdge {
		t.Errorf("Podos-Via: %q, want one line %q", h[consoleViaHdr], sdk.ViaEdge)
	}
	if len(h[consoleAccHdr]) != 1 || h.Get(consoleAccHdr) != consoleToken {
		t.Errorf("Podos-Access: %q, want the token once", h[consoleAccHdr])
	}
	for _, n := range []string{consoleAssert, "Cf-Connecting-Ip", "Cf-Ray"} {
		if h.Get(n) != "" {
			t.Errorf("the daemon got %s: strip_headers did not remove it", n)
		}
	}
	if s.Path != "/x" || s.Query != "q=1" {
		t.Errorf("the daemon got %s?%s", s.Path, s.Query)
	}
	if h.Get("X-Forwarded-Proto") != "https" || h.Get("X-Forwarded-For") != consoleVisitor {
		t.Errorf("X-Forwarded-Proto=%q X-Forwarded-For=%q", h.Get("X-Forwarded-Proto"), h.Get("X-Forwarded-For"))
	}
}

func caseConsoleNoToken(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	if st := e.get(edgePeer1, consoleHost, "/", consoleVisitorLine); st != 200 {
		t.Fatalf("no token: status %d", st)
	}
	h := f.daemon.last().Header
	if h.Get(consoleViaHdr) != sdk.ViaEdge {
		t.Errorf("Podos-Via without a token: %q", h[consoleViaHdr])
	}
	if h[consoleAccHdr] != nil {
		t.Errorf("Podos-Access is sent without a token: %q", h[consoleAccHdr])
	}
	// A line that is no token (not the characters of a JWT) is not handed on.
	if st := e.get(edgePeer1, consoleHost, "/", consoleVisitorLine, consoleAssert+": not a token"); st != 200 {
		t.Fatalf("a line that is no token: status %d", st)
	}
	if h := f.daemon.last().Header; h[consoleAccHdr] != nil || h.Get(consoleAssert) != "" {
		t.Errorf("a line that is no token reached the daemon: %q %q", h[consoleAccHdr], h[consoleAssert])
	}
}

func caseConsoleWrongPeer(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	for _, peer := range []string{edgePeer2, edgeStray} {
		e.refused("peer "+peer, peer, edgeGet(consoleHost, "/", consoleVisitorLine, consoleAssert+": "+consoleToken), 421, e.app)
	}
	if n := f.daemon.count(); n != 0 {
		t.Errorf("the daemon got %d requests from a wrong peer", n)
	}
}

// The same host on ports 80 and 443 never carries the two headers, whatever
// the client sends. An edge host answers 308 on port 80 (13.14 rule 6), so
// only 443 reaches the daemon; if a proxy did serve it on 80, the headers
// would still have to be absent.
func caseConsolePublic(t *testing.T, f *pfx) {
	consoleSetup(t, f)
	a := f.get("https", consoleHost, "/x", hdr(consoleAssert, consoleToken, "Cf-Connecting-Ip", consoleVisitor))
	if a.StatusCode != 200 || f.daemon.count() != 1 {
		t.Fatalf("443: status %d, daemon got %d", a.StatusCode, f.daemon.count())
	}
	if h := f.daemon.last().Header; h[consoleViaHdr] != nil || h[consoleAccHdr] != nil || h.Get(consoleAssert) != "" {
		t.Errorf("443: the daemon got Podos-Via %q, Podos-Access %q, assertion %q", h[consoleViaHdr], h[consoleAccHdr], h.Get(consoleAssert))
	}
	before := f.daemon.count()
	f.get("http", consoleHost, "/y", hdr(consoleAssert, consoleToken))
	if f.daemon.count() > before {
		h := f.daemon.last().Header
		if h[consoleViaHdr] != nil || h[consoleAccHdr] != nil || h.Get(consoleAssert) != "" {
			t.Errorf("80: the daemon got Podos-Via %q, Podos-Access %q, assertion %q", h[consoleViaHdr], h[consoleAccHdr], h.Get(consoleAssert))
		}
	}
	if a := f.get("https", consoleReg, "/", hdr(consoleAssert, consoleToken)); a.StatusCode != 200 {
		t.Fatalf("registry host on 443: status %d", a.StatusCode)
	}
	if h := f.daemon.last().Header; h[consoleViaHdr] != nil || h[consoleAccHdr] != nil || h.Get("Podos-Route") != "registry" {
		t.Errorf("registry route on 443: Podos-Via %q, Podos-Access %q, Podos-Route %q", h[consoleViaHdr], h[consoleAccHdr], h.Get("Podos-Route"))
	}
	f.get("https", consoleUnmark, "/", hdr(consoleAssert, consoleToken))
	if h := f.daemon.last().Header; h[consoleViaHdr] != nil || h[consoleAccHdr] != nil || h.Get("Podos-Route") != "server" {
		t.Errorf("an unmarked server host: Podos-Via %q, Podos-Access %q, Podos-Route %q", h[consoleViaHdr], h[consoleAccHdr], h.Get("Podos-Route"))
	}
}

func caseConsoleTwoLines(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	e.refused("two assertion lines", edgePeer1,
		edgeGet(consoleHost, "/", consoleVisitorLine, consoleAssert+": "+consoleToken, "cf-access-jwt-assertion: "+consoleToken), 400, e.app)
	e.refused("two lines, one empty", edgePeer1,
		edgeGet(consoleHost, "/", consoleVisitorLine, consoleAssert+": "+consoleToken, consoleAssert+": "), 400, e.app)
	if n := f.daemon.count(); n != 0 {
		t.Errorf("the daemon got %d requests with two assertion lines", n)
	}
}

func caseConsoleClientHeaders(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	for _, l := range []string{"Podos-Via: edge", "podos-via: x", "Podos-Access: " + consoleToken, "PODOS-ACCESS: x"} {
		e.refused("edge "+l, edgePeer1, edgeGet(consoleHost, "/", consoleVisitorLine, l), 400, e.app)
		for _, tls := range []bool{false, true} {
			st, _ := f.raw(tls, consoleHost, edgeGet(consoleHost, "/", l))
			if st != 400 {
				t.Errorf("public listener (tls=%v) with %q: want 400, got %d", tls, l, st)
			}
		}
	}
	if n := f.daemon.count(); n != 0 {
		t.Errorf("the daemon got %d requests with a client's Podos header", n)
	}
}

func caseConsoleOnlyServer(t *testing.T, f *pfx) {
	e := consoleSetup(t, f)
	tok := consoleAssert + ": " + consoleToken
	e.refused("an unmarked host with a server route", edgePeer1, edgeGet(consoleUnmark, "/", consoleVisitorLine, tok), 421, e.app)
	e.refused("a registry route of an edge host", edgePeer1, edgeGet(consoleReg, "/", consoleVisitorLine, tok), 421, e.app)
	e.refused("the notice route of the console host", edgePeer1, edgeGet(consoleHost, "/.notice/x", consoleVisitorLine, tok), 421, e.app)
	e.refused("an acme route", edgePeer1, edgeGet(consoleHost, "/.well-known/acme-challenge/t", consoleVisitorLine, tok), 421, e.app)
	if n := f.daemon.count(); n != 0 {
		t.Errorf("the daemon got %d requests through a refused route", n)
	}
}

func caseConsoleWebSocket(t *testing.T, f *pfx) {
	consoleSetup(t, f)
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(edgePeer1)}}
	c, err := d.Dial("tcp", f.core.EdgeAddr())
	if err != nil {
		if strings.Contains(err.Error(), syscall.EADDRNOTAVAIL.Error()) || strings.Contains(err.Error(), syscall.EINVAL.Error()) {
			t.Skipf("this host cannot connect from %s: %v", edgePeer1, err)
		}
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\n%s\r\n%s: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
		consoleHost, consoleVisitorLine, consoleAssert, consoleToken)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("websocket: no answer: %v", err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("websocket upgrade answered %d, want 101", resp.StatusCode)
	}
	if err := echo(c, br, "hello"); err != nil {
		t.Errorf("the websocket does not carry data: %v", err)
	}
	h := f.daemon.last().Header
	if h.Get(consoleViaHdr) != sdk.ViaEdge || h.Get(consoleAccHdr) != consoleToken || !strings.EqualFold(h.Get("Upgrade"), "websocket") {
		t.Errorf("the upgrade reached the daemon with Podos-Via %q, Podos-Access %q, Upgrade %q", h[consoleViaHdr], h[consoleAccHdr], h.Get("Upgrade"))
	}
}
