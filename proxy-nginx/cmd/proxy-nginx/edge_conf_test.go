package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func edgeTable() sdk.ProxyTable {
	return sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Edge: &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"},
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts: []sdk.ProxyHost{{Host: "A.example", TLS: "off", EdgePeer: "127.0.0.2"}, {Host: "*.w.example", TLS: "off", EdgePeer: "127.0.0.3"}, {Host: "b.example", TLS: "off"}}}
}

// With two listeners no server of the edge exists; with three there is one,
// on the third socket, plain HTTP, with $edge set.
func TestEdgeServerOnlyWithThreeListeners(t *testing.T) {
	two := []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true}}
	c, err := confFor("/d", "/m.so", two, edgeTable())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.text(), "10.91.0.1") || !strings.Contains(c.text(), "$edge { default 0; }") {
		t.Error("an edge entry with two listeners")
	}
	c, err = confFor("/d", "/m.so", append(two, listenSpec{Addr: netip.MustParseAddrPort("10.91.0.1:8080"), Edge: true}), edgeTable())
	if err != nil {
		t.Fatal(err)
	}
	txt := c.text()
	// The third socket is a listen of the plain server, not a server with a copy
	// of the locations (finding 23), and $edge is told by the socket's address.
	if n := strings.Count(txt, "listen 10.91.0.1:8080 default_server;"); n != 1 || strings.Count(txt, "location / {") != 2 {
		t.Errorf("want one listen of the plain server on the third socket and two servers with locations")
	}
	if !strings.Contains(txt, `map "$server_addr:$server_port" $edge { default 0; "10.91.0.1:8080" 1; }`) {
		t.Errorf("the $edge map is missing or not keyed by the socket")
	}
	if strings.Contains(txt, "set $edge") {
		t.Error("$edge must not be set by a server")
	}
	if strings.Contains(txt, "realip") || strings.Contains(txt, "proxy_protocol") {
		t.Error("the peer must not be rewritten before the comparison (S5)")
	}
}

// The edge hosts are keys "peer|host" of the hosts dictionary; a wildcard is none.
func TestEdgeKeysInTheTable(t *testing.T) {
	w, _, _, err := wanted(edgeTable())
	if err != nil {
		t.Fatal(err)
	}
	if w["hosts"]["127.0.0.2|a.example"] != "1" || w["hosts"][" edge_header"] != "cf-connecting-ip" {
		t.Errorf("hosts: %v", w["hosts"])
	}
	for k := range w["hosts"] {
		if strings.Contains(k, "|") && k != "127.0.0.2|a.example" {
			t.Errorf("unexpected edge key %q", k)
		}
	}
	tb := edgeTable()
	tb.Edge = nil
	w, _, _, _ = wanted(tb)
	for k := range w["hosts"] {
		if strings.Contains(k, "|") || k == " edge_header" {
			t.Errorf("without the edge, key %q", k)
		}
	}
	tb = edgeTable()
	tb.Hosts[0].EdgePeer = "::1"
	if _, _, _, err := wanted(tb); err == nil {
		t.Error("an edge_peer that is not IPv4 must be refused")
	}
}

// A wildcard edge socket is told by its port, and must not share it.
func TestEdgeWildcardSocket(t *testing.T) {
	ls := []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true},
		{Addr: netip.MustParseAddrPort("0.0.0.0:8080"), Edge: true}}
	c, err := confFor("/d", "/m.so", ls, edgeTable())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.text(), `$edge { default 0; "~:8080$" 1; }`) {
		t.Error("a wildcard edge socket must be keyed by its port")
	}
	ls[2].Addr = netip.MustParseAddrPort("0.0.0.0:80")
	if _, err := confFor("/d", "/m.so", ls, edgeTable()); err == nil {
		t.Error("a wildcard edge socket on the port of the public one must be refused")
	}
}
