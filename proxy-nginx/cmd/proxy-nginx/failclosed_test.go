//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// A script error in the decision (njs exception) is a 503 with the reason
// no_backend, the word HAProxy's plugin logs for its own 503 when its Lua
// failed; it is never a pass and never another status (PROTOCOL.md 13.12,
// fail closed).
func TestScriptErrorIsA503WithReasonNoBackend(t *testing.T) {
	nginxPaths(t)
	old := routeJS
	hook := "function run(r, v) {\n  if (r.uri === \"/boom\") { throw new Error(\"boom\"); }\n"
	if !bytes.Contains(old, []byte("function run(r, v) {\n")) {
		t.Fatal("route.js has no run() to break")
	}
	routeJS = bytes.Replace(old, []byte("function run(r, v) {\n"), []byte(hook), 1)
	t.Cleanup(func() { routeJS = old })
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	addr := strings.TrimPrefix(bk.srv.URL, "http://")
	rt := sdk.ProxyRoute{ID: "r0", Host: "shop.test", Path: "", AllowPlainHTTP: true,
		Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}}}
	tbl := testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off"}}, []sdk.ProxyRoute{rt})
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})
	r.apply(tbl)
	if rp := r.do("GET", "/boom", "shop.test", "127.0.0.1", nil, 0); rp.status != 503 || rp.line["n"] != "no_backend" {
		t.Errorf("a script error answered %d with reason %q, want 503 no_backend", rp.status, rp.line["n"])
	}
	if bk.count() != 0 {
		t.Errorf("a request with a script error reached the backend")
	}
	if rp := r.do("GET", "/fine", "shop.test", "127.0.0.1", nil, 0); rp.status != 200 {
		t.Errorf("the next request: %d", rp.status)
	}
}
