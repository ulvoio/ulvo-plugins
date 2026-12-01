package main

import (
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func caseTable() sdk.ProxyTable {
	t := testTable()
	one := []sdk.ProxyBackend{{Addr: "10.88.0.4:8080"}}
	t.Hosts = []sdk.ProxyHost{
		{Host: "g.example.com", TLS: "off", Guarded: true},
		{Host: "plain.example.com", TLS: "off", Guarded: true}, // guarded, no route guards
		{Host: "open.example.com", TLS: "off"},
	}
	t.Routes = []sdk.ProxyRoute{
		{ID: "g-root", Host: "g.example.com", Path: "/", Backends: one},
		{ID: "g-admin", Host: "g.example.com", Path: "/Admin", Backends: one, Guards: true, Deny: []string{"10.0.0.0/8"}},
		{ID: "g-login", Host: "g.example.com", Path: "/login", Exact: true, Backends: one, Guards: true, Deny: []string{"10.0.0.0/8"}},
		{ID: "g-closed", Host: "g.example.com", Path: "/shut", Guards: true, Backends: []sdk.ProxyBackend{}},
		{ID: "p-root", Host: "plain.example.com", Path: "/", Backends: one},
		{ID: "o-root", Host: "open.example.com", Path: "/", Backends: one},
		{ID: "o-admin", Host: "open.example.com", Path: "/admin", Backends: one, Guards: true},
	}
	return t
}

func TestCaseGuardMaps(t *testing.T) {
	f := parseSplit(t, caseTable()).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true)
	flags := map[string]string{}
	for _, ln := range strings.Split(strings.TrimSpace(f.Maps["hosts"]), "\n") {
		k, v, _ := strings.Cut(ln, " ")
		flags[k] = v
	}
	if !strings.Contains(flags["g.example.com"], "c") {
		t.Errorf("a guarded host with guarding routes has no flag c: %q", flags["g.example.com"])
	}
	for _, h := range []string{"plain.example.com", "open.example.com"} {
		if strings.Contains(flags[h], "c") {
			t.Errorf("%s has flag c: %q", h, flags[h])
		}
	}
	// the guards are under their folded paths, the exact one marked, the length is the written one
	want := "g.example.com/admin/ 6\ng.example.com/shut/ 5\n=g.example.com/login| 6\n"
	got := f.Maps["guard"]
	for _, ln := range strings.Split(strings.TrimSpace(want), "\n") {
		if !strings.Contains(got, ln+"\n") {
			t.Errorf("guard map lacks %q: %q", ln, got)
		}
	}
	if strings.Count(got, "\n") != 3 {
		t.Errorf("guard map: %q", got)
	}
	// the lengths of every route of the guarded host (the root is 0), of no other host
	for _, ln := range []string{"g-root 0", "g-admin 6", "g-login 6", "g-closed 5"} {
		if !strings.Contains(f.Maps["glen"], ln+"\n") {
			t.Errorf("glen lacks %q: %q", ln, f.Maps["glen"])
		}
	}
	if strings.Count(f.Maps["glen"], "\n") != 4 {
		t.Errorf("glen: %q", f.Maps["glen"])
	}
}

// A table without a guarding route has no guard line and no flag, so no
// request does the work; the rules are in the configuration all the same and
// wait for a host with the flag.
func TestCaseNoGuardsNoLines(t *testing.T) {
	tb := caseTable()
	for i := range tb.Routes {
		tb.Routes[i].Guards = false
	}
	f := parseSplit(t, tb).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true)
	if f.Maps["guard"] != "" || f.Maps["glen"] != "" || strings.Contains(f.Maps["hosts"], "c\n") {
		t.Errorf("guard %q glen %q hosts %q", f.Maps["guard"], f.Maps["glen"], f.Maps["hosts"])
	}
}

func TestCaseRulesInTheFrontend(t *testing.T) {
	cfg := frontendsText(t)
	for _, fe := range []string{"frontend fe_http", "frontend fe_https"} {
		part := cfg[strings.Index(cfg, fe):]
		fold := strings.Index(part, "set-var(txn.gk) var(txn.kk),regsub(%C4%B[01],i,g),regsub(%C5%BF,s,g),regsub(%E2%84%AA,k,g),lower if { var(txn.hf) -m sub c }")
		amb := strings.Index(part, "p_bsl")
		ret := strings.Index(part, "status 400 content-type text/plain string \"bad request\\n\" if { var(txn.ab) -m found }")
		notFound := strings.Index(part, "unknown host")
		gate := strings.Index(part, "lua.podos_gate")
		if fold < 0 || !(amb < fold && fold < ret && ret < notFound && notFound < gate) {
			t.Errorf("%s: order amb %d fold %d 400 %d 404 %d gate %d", fe, amb, fold, ret, notFound, gate)
		}
	}
}
