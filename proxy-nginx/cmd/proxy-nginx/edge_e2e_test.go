//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// The edge listener on the real nginx: it is a second socket of the plain
// server (round 14a, finding 23), so $edge must come from the socket alone.
// And port 80 never serves an edge host, whatever the table's redirect flag
// says (finding 36).
func TestEdgeListenerAndPort80(t *testing.T) {
	nginxPaths(t)
	rigEdge = true
	t.Cleanup(func() { rigEdge = false })
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	be := []sdk.ProxyBackend{{Addr: addr, Weight: 1}}
	tbl := testTable([]sdk.ProxyHost{
		{Host: "edge.test", TLS: "off", EdgePeer: "127.0.0.2"}, // RedirectHTTPS is false on purpose
		{Host: "plain.test", TLS: "off"},
	}, []sdk.ProxyRoute{
		{ID: "r-e", Host: "edge.test", Path: "/", AllowPlainHTTP: true, Backends: be},
		{ID: "r-po", Host: "edge.test", Path: "/po/", PlainOnly: true, Backends: be},
		{ID: "r-p", Host: "plain.test", Path: "/", Backends: be},
	})
	tbl.Edge = &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"}
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	visitor := map[string]string{"Cf-Connecting-Ip": "203.0.113.7"}

	// Finding 36: 308 on port 80 for an edge host, also with allow-plain-http
	// and redirect_https false; only its plain-only route is served there.
	if rp := r.do("GET", "/t", "edge.test", "127.0.0.1", nil, 0); rp.status != 308 {
		t.Errorf("edge host on port 80: status %d, want 308", rp.status)
	}
	if rp := r.do("GET", "/po/x", "edge.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("plain-only route of an edge host on port 80: status %d, want 200", rp.status)
	}
	if rp := r.do("GET", "/t", "plain.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("an ordinary host on port 80: status %d, want 200", rp.status)
	}

	// The edge socket: the right peer is served, any other is 421, a host that is
	// no edge host is 421, and a plain-only route is 421.
	if rp := r.doOn(r.edgePort, "GET", "/t", "edge.test", "127.0.0.2", visitor, 0); rp.status != 200 {
		t.Errorf("edge listener, right peer: status %d, want 200", rp.status)
	} else if c, _ := rp.line["c"].(string); c != "203.0.113.7" {
		t.Errorf("edge listener: client in the line %q, want the visitor's address", c)
	}
	for _, c := range []struct{ what, host, peer, path string }{
		{"wrong peer", "edge.test", "127.0.0.3", "/t"},
		{"not an edge host", "plain.test", "127.0.0.2", "/t"},
		{"plain-only route", "edge.test", "127.0.0.2", "/po/x"},
	} {
		if rp := r.doOn(r.edgePort, "GET", c.path, c.host, c.peer, visitor, 0); rp.status != 421 {
			t.Errorf("edge listener, %s: status %d, want 421", c.what, rp.status)
		}
	}

	// The public socket does not believe the visitor header, and is no edge.
	if rp := r.do("GET", "/t", "plain.test", "127.0.0.2", visitor, 0); rp.status != 200 {
		t.Errorf("public socket: status %d, want 200", rp.status)
	} else if c, _ := rp.line["c"].(string); c != "127.0.0.2" {
		t.Errorf("public socket: client in the line %q, want the peer 127.0.0.2", c)
	}
}
