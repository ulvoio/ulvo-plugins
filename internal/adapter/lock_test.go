package adapter

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func lockTable(proxied string, sources ...string) sdk.ProxyTable {
	return sdk.ProxyTable{
		Edge:   &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip", Sources: sources},
		Hosts:  []sdk.ProxyHost{{Host: "a.example.com", Proxied: proxied}},
		Routes: []sdk.ProxyRoute{{ID: "r", Host: "a.example.com", Path: "/"}},
	}
}

func TestCheckLockRefusals(t *testing.T) {
	many := make([]string, sdk.MaxSources+1)
	for i := range many {
		many[i] = fmt.Sprintf("198.51.%d.0/24", i)
	}
	bad := map[string]sdk.ProxyTable{
		"65 sources":      lockTable(sdk.ProxiedLock, many...),
		"not a prefix":    lockTable(sdk.ProxiedLock, "198.51.100.0"),
		"proxied value":   lockTable("maybe", "198.51.100.0/24"),
		"edge peer":       func() sdk.ProxyTable { t := lockTable("lock"); t.Hosts[0].EdgePeer = "10.0.0.1"; return t }(),
		"to daemon":       func() sdk.ProxyTable { t := lockTable("lock"); t.Routes[0].ToDaemon = sdk.DaemonServer; return t }(),
		"no edge section": func() sdk.ProxyTable { t := lockTable("lock"); t.Edge = nil; return t }(),
		"to daemon in order": func() sdk.ProxyTable {
			t := lockTable("open")
			t.Routes[0].Host = "A.example.com"
			t.Routes[0].ToDaemon = sdk.DaemonACME
			return t
		}(),
	}
	for name, tb := range bad {
		if _, err := CheckLock(tb); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the cap itself, an empty list, an unmarked table and a hostless daemon route are fine
	for name, tb := range map[string]sdk.ProxyTable{
		"64 sources": lockTable(sdk.ProxiedLock, many[:sdk.MaxSources]...),
		"no sources": lockTable(sdk.ProxiedLock),
		"unmarked":   lockTable(""),
		"hostless daemon": func() sdk.ProxyTable {
			t := lockTable("lock", "198.51.100.0/24")
			t.Routes = append(t.Routes, sdk.ProxyRoute{ID: "acme", Path: "/.well-known/", ToDaemon: sdk.DaemonACME, PlainOnly: true})
			return t
		}(),
	} {
		if _, err := CheckLock(tb); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLockSourcesAreMaskedAndUnmapped(t *testing.T) {
	l, err := CheckLock(lockTable(sdk.ProxiedLock, "198.51.100.77/24", "2001:db8:1:ffff::1/48", "::ffff:192.0.2.0/120"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"198.51.100.0/24", "2001:db8:1::/48", "192.0.2.0/24"}
	for i, p := range l.Sources {
		if p.String() != want[i] {
			t.Errorf("source %d is %s, want %s", i, p, want[i])
		}
	}
	for addr, in := range map[string]bool{
		"198.51.100.9": true, "::ffff:198.51.100.9": true, "198.51.101.9": false,
		"2001:db8:1::9": true, "2001:db8:2::9": false, "::ffff:192.0.2.5": true,
	} {
		if got := l.Contains(netip.MustParseAddr(addr)); got != in {
			t.Errorf("%s inside: %v, want %v", addr, got, in)
		}
	}
	r := l.Ranges()
	if len(r) != 3 || len(r[0]) != 5 || r[0][4] != 24 || len(r[1]) != 17 || r[1][16] != 48 {
		t.Errorf("ranges %v", r)
	}
}

// The core sends a marked host whose certificate is not ready with a route
// to_daemon "notice" (pluginproxy/encode.go): the table is accepted.
func TestCheckLockAcceptsANoticeRouteOnAMarkedHost(t *testing.T) {
	tb := sdk.ProxyTable{
		Edge:   &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip", Sources: []string{"173.245.48.0/20"}},
		Hosts:  []sdk.ProxyHost{{Host: "a.example.com", TLS: "off", Proxied: sdk.ProxiedLock}},
		Routes: []sdk.ProxyRoute{{ID: "r", Host: "a.example.com", Path: "/", ToDaemon: sdk.DaemonNotice, PlainOnly: true}},
	}
	if _, err := CheckLock(tb); err != nil {
		t.Fatalf("the table the core sends is refused: %v", err)
	}
	tb.Routes[0].ToDaemon = sdk.DaemonServer
	if _, err := CheckLock(tb); err == nil {
		t.Error("a marked host with a route to the daemon's server was accepted")
	}
}
