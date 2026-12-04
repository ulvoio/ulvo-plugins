package adapter

import (
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func consoleTable(routes ...sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		Edge:   &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"},
		Hosts:  []sdk.ProxyHost{{Host: "Podos.Example.com", EdgePeer: "10.0.0.2"}, {Host: "plain.example.com"}},
		Routes: routes,
	}
}

func TestCheckConsole(t *testing.T) {
	srv := func(id, host string) sdk.ProxyRoute {
		return sdk.ProxyRoute{ID: id, Host: host, Path: "/", ToDaemon: sdk.DaemonServer}
	}
	acme := sdk.ProxyRoute{ID: "acme", Host: "podos.example.com", Path: "/.well-known/", ToDaemon: sdk.DaemonACME, PlainOnly: true}
	reg := sdk.ProxyRoute{ID: "reg", Host: "podos.example.com", Path: "/v2/", ToDaemon: sdk.DaemonRegistry}
	plainOnly := srv("po", "podos.example.com")
	plainOnly.PlainOnly = true
	for _, c := range []struct {
		name string
		t    sdk.ProxyTable
		bad  string
	}{
		{"the server route of an edge host", consoleTable(srv("s", "podos.example.com")), ""},
		{"other daemon routes stay 421, not a refusal", consoleTable(srv("s", "podos.example.com"), acme, reg), ""},
		{"a server route of an ordinary host", consoleTable(srv("s", "plain.example.com")), ""},
		{"plain_only", consoleTable(plainOnly), "exact and not plain_only"},
		{"two server routes", consoleTable(srv("a", "podos.example.com"), srv("b", "PODOS.example.com")), "more than one"},
	} {
		err := CheckConsole(c.t)
		if c.bad == "" && err != nil || c.bad != "" && (err == nil || !strings.Contains(err.Error(), c.bad)) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.bad)
		}
	}
	// without an edge section nothing is checked
	tb := consoleTable(plainOnly)
	tb.Edge = nil
	if err := CheckConsole(tb); err != nil {
		t.Errorf("no edge: %v", err)
	}
}

func TestIsConsoleRoute(t *testing.T) {
	for _, c := range []struct {
		r    sdk.ProxyRoute
		want bool
	}{
		{sdk.ProxyRoute{Host: "a.example.com", ToDaemon: sdk.DaemonServer}, true},
		{sdk.ProxyRoute{Host: "", ToDaemon: sdk.DaemonServer}, false},
		{sdk.ProxyRoute{Host: "*.example.com", ToDaemon: sdk.DaemonServer}, false},
		{sdk.ProxyRoute{Host: "a.example.com", ToDaemon: sdk.DaemonServer, PlainOnly: true}, false},
		{sdk.ProxyRoute{Host: "a.example.com", ToDaemon: sdk.DaemonRegistry}, false},
		{sdk.ProxyRoute{Host: "a.example.com"}, false},
	} {
		if got := IsConsoleRoute(c.r); got != c.want {
			t.Errorf("%+v: %v, want %v", c.r, got, c.want)
		}
	}
}
