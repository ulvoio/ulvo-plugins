package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func edgeTable() sdk.ProxyTable {
	tb := testTable()
	tb.Edge = &sdk.ProxyEdge{VisitorHeader: "CF-Connecting-IP"}
	tb.Hosts = append(tb.Hosts,
		sdk.ProxyHost{Host: "edge.example.com", TLS: "on", Certificate: "sha256:bb", HSTS: true, EdgePeer: "10.99.0.2"},
		sdk.ProxyHost{Host: "nocert.example.com", TLS: "off", EdgePeer: "10.99.0.3"})
	tb.Routes = append(tb.Routes,
		sdk.ProxyRoute{ID: "e-1", Host: "edge.example.com", Path: "/", AllowPlainHTTP: true, Backends: []sdk.ProxyBackend{{Addr: "10.88.0.4:8080"}}},
		sdk.ProxyRoute{ID: "e-d", Host: "edge.example.com", Path: "/_d/", ToDaemon: "registry"},
		// round 14d: the server route of an edge host is the console route, served
		sdk.ProxyRoute{ID: "e-c", Host: "edge.example.com", Path: "/console/", ToDaemon: "server"},
		sdk.ProxyRoute{ID: "e-p", Host: "edge.example.com", Path: "/plain/", PlainOnly: true, Backends: []sdk.ProxyBackend{{Addr: "10.88.0.4:8080"}}},
		sdk.ProxyRoute{ID: "e-n", Host: "nocert.example.com", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.5:8080"}}})
	return tb
}

func edgeListeners() []listenSpec {
	return append(testListeners(), listenSpec{Addr: netip.MustParseAddrPort("10.99.0.1:8081"), Edge: true})
}

func TestEdgeMapsAndHosts(t *testing.T) {
	m := mustParse(t, edgeTable())
	f := m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, edgeListeners(), true)
	if got := f.Maps["edge"]; got != "10.99.0.2|edge.example.com 1\n10.99.0.3|nocert.example.com 1\n" {
		t.Errorf("edge map %q", got)
	}
	// every route of an edge host is in the edge route map; the ones the edge
	// does not serve have the value !ID
	for _, want := range []string{"edge.example.com/ e-1\n", "edge.example.com/_d/ !e-d\n", "edge.example.com/console/ e-c\n", "edge.example.com/plain/ !e-p\n", "nocert.example.com/ e-n\n"} {
		if !strings.Contains(f.Maps["routeedge"], want) {
			t.Errorf("routeedge lacks %q: %q", want, f.Maps["routeedge"])
		}
	}
	// no edge line for the other hosts, and a route of another host is not here
	if strings.Contains(f.Maps["routeedge"], "app.example.com") {
		t.Errorf("routeedge holds a route of an ordinary host")
	}
	// a nocert edge host is a TLS host that has no certificate: 308 on 80
	if !strings.Contains(f.Maps["hosts"], "nocert.example.com xr\n") {
		t.Errorf("hosts: %q", f.Maps["hosts"])
	}
	// an edge host WITH a certificate and no redirect_https is redirected on 80
	// as well (finding 36): the flag r is forced for any host with edge_peer
	if !strings.Contains(f.Maps["hosts"], "edge.example.com xrht\n") {
		t.Errorf("an edge host with a certificate is not redirected on 80: %q", f.Maps["hosts"])
	}
	// allow_plain_http does not keep an edge host's route plain on port 80
	if strings.Contains(f.Maps["plainok"], "e-1 ") {
		t.Errorf("an edge host's route is served plain on 80: %q", f.Maps["plainok"])
	}
	if strings.Contains(f.Maps["route443"], "nocert.example.com") {
		t.Errorf("a host without a certificate is on 443")
	}
}

func TestEdgeFrontendOrder(t *testing.T) {
	m := mustParse(t, edgeTable())
	cfg := m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, edgeListeners(), true).cfg()
	i := strings.Index(cfg, "frontend fe_edge from fdef")
	if i < 0 {
		t.Fatal("no edge frontend")
	}
	fe := cfg[i:]
	if j := strings.Index(fe, "\nbackend "); j > 0 {
		fe = fe[:j]
	}
	if !strings.Contains(fe, "bind fd@5 #") || strings.Contains(fe, "accept-proxy") || strings.Contains(fe, "ssl") {
		t.Errorf("the edge bind: %q", fe[:80])
	}
	// the order of the six rules: peer, route kind, visitor header, set-src, strip
	order := []string{
		`set-var-fmt(txn.ep) "%[src]|`, `map_str(/run/p/cfg/m/edge.map)`, `var(txn.id) -m beg !`,
		`req.fhdr_cnt(cf-connecting-ip) eq 1`, `http-request set-src req.fhdr(cf-connecting-ip)`,
		`http-request del-header x-real-ip`, `set-header X-Forwarded-For`,
	}
	at := 0
	for _, s := range order {
		k := strings.Index(fe[at:], s)
		if k < 0 {
			t.Fatalf("%q is not after position %d", s, at)
		}
		at += k + len(s)
	}
	// no set-src before the lookup, and the public frontends have none at all
	if k := strings.Index(fe, "set-src"); k < strings.Index(fe, "map_str(/run/p/cfg/m/edge.map)") {
		t.Errorf("set-src before the peer lookup")
	}
	// Round 14c (13.15): a public frontend has set-src for a peer inside the
	// origin lock only, after the 403 and from the connection's own address.
	pub := cfg[:i]
	if k := strings.Index(pub, "set-src"); k >= 0 {
		line := pub[k:]
		line = line[:strings.Index(line, "\n")]
		if !strings.Contains(line, "if { var(txn.rv) -m found }") {
			t.Errorf("a public frontend's set-src is not for the origin lock: %q", line)
		}
		if strings.Index(pub, "status 403") > k || strings.Contains(pub, "set-var(txn.peerhex) src,hex") {
			t.Errorf("the lock's 403 must come before set-src, and the peer is fc_src")
		}
	}
	// the visitor header is not removed before it is read, and the public
	// frontends strip at once
	if strings.Index(fe, "http-request del-header x-real-ip") < strings.Index(fe, "http-request set-src") {
		t.Errorf("strip_headers before the visitor header is read")
	}
	if !strings.Contains(cfg[:i], "http-request del-header x-real-ip") {
		t.Errorf("a public frontend lost its strip lines")
	}
	// HTTPS on the edge: no 308 and no ACME redirect, HSTS as on 443
	if strings.Contains(fe, "redirect code 308") || !strings.Contains(fe, "Strict-Transport-Security") ||
		!strings.Contains(fe, "set-header X-Forwarded-Proto https") {
		t.Errorf("the edge is not HTTPS")
	}
}

func TestEdgeNoEdgeListenerNoFrontend(t *testing.T) {
	m := mustParse(t, edgeTable())
	cfg := m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).cfg()
	if strings.Contains(cfg, "fe_edge") || strings.Contains(cfg, "fd@5") {
		t.Errorf("an edge frontend without an edge listener")
	}
	// without an edge section the third socket is served with a 421 for all
	tb := edgeTable()
	tb.Edge = nil
	cfg = mustParse(t, tb).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, edgeListeners(), true).cfg()
	if !strings.Contains(cfg, "frontend fe_edge from fdef\n    bind fd@5 #") || !strings.Contains(cfg, "status 421") {
		t.Errorf("no minimal edge frontend")
	}
}

func TestEdgeParseRefusals(t *testing.T) {
	for name, tweak := range map[string]func(*sdk.ProxyTable){
		"peer not an address": func(tb *sdk.ProxyTable) { tb.Hosts[2].EdgePeer = "edge" },
		"peer IPv6":           func(tb *sdk.ProxyTable) { tb.Hosts[2].EdgePeer = "fd00::2" },
		"peer mapped":         func(tb *sdk.ProxyTable) { tb.Hosts[2].EdgePeer = "::ffff:10.99.0.2" },
		"peer with a port":    func(tb *sdk.ProxyTable) { tb.Hosts[2].EdgePeer = "10.99.0.2:80" },
		"peer leading zero":   func(tb *sdk.ProxyTable) { tb.Hosts[2].EdgePeer = "10.099.0.2" },
		"peer on a wildcard":  func(tb *sdk.ProxyTable) { tb.Hosts[1].EdgePeer = "10.99.0.2" },
		"header with a colon": func(tb *sdk.ProxyTable) { tb.Edge.VisitorHeader = "cf:ip" },
		"header empty":        func(tb *sdk.ProxyTable) { tb.Edge.VisitorHeader = "" },
		"header of the proxy": func(tb *sdk.ProxyTable) { tb.Edge.VisitorHeader = "x-forwarded-for" },
		"header podos-":       func(tb *sdk.ProxyTable) { tb.Edge.VisitorHeader = "podos-client" },
	} {
		tb := edgeTable()
		tweak(&tb)
		if _, err := parse(tb); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEdgeMapOrderOfAChangedPeer(t *testing.T) {
	// a changed peer is a map update (union, then the final form), no reload: the
	// head of the configuration is the same
	a := mustParse(t, edgeTable())
	tb := edgeTable()
	tb.Hosts[2].EdgePeer = "10.99.0.7"
	b := mustParse(t, tb)
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	fa, fb := a.text(l, edgeListeners(), true), b.text(l, edgeListeners(), true)
	if fa.Head != fb.Head {
		t.Errorf("a changed peer changes the head (a reload)")
	}
	if u := unionMap("edge", fa.Maps["edge"], fb.Maps["edge"]); !strings.Contains(u, "10.99.0.2|edge") || !strings.Contains(u, "10.99.0.7|edge") {
		t.Errorf("union %q", u)
	}
}
