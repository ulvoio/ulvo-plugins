package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEarlyLineIsTold(t *testing.T) {
	early := `<134>x: {"id":"r-1","s":-1,"d":0.0e-3,"i":0,"o":0,"f":"----","z":"-","b":"-:-","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`
	closed := `<134>x: {"id":"r-1","s":-1,"d":5.0e-3,"i":0,"o":0,"f":"CH--","z":"1","b":"s1","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`
	ok := `<134>x: {"id":"r-1","s":200,"d":5.0e-3,"i":0,"o":0,"f":"----","z":"1","b":"s1","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`
	for _, tc := range []struct {
		name, line string
		want       bool
	}{{"early", early, true}, {"close with status -1", closed, false}, {"normal", ok, false}} {
		if got := isEarly([]byte(tc.line)); got != tc.want {
			t.Errorf("%s: isEarly = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestZIsSetAfterDoLog(t *testing.T) {
	cfg := mustParse(t, testTable()).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).cfg()
	if !strings.Contains(cfg, `"z":"%[var(txn.z),json]","b":`) {
		t.Error("the log format has no z field")
	}
	if !strings.Contains(cfg, "    http-request do-log\n    http-request set-var(txn.z) int(1)\n") {
		t.Error("txn.z must be set right after do-log")
	}
}

func TestRoutingMapsAreCommittedLast(t *testing.T) {
	i := func(n string) int { return slices.Index(mapNames, n) }
	for _, other := range []string{"plainok", "body", "timeout", "sec", "daemon"} {
		for _, route := range []string{"hosts", "acme", "route80", "route443"} {
			if i(other) > i(route) {
				t.Errorf("%s is committed after %s", other, route)
			}
		}
	}
}

func TestRefusedApplyLeavesNoNewPEM(t *testing.T) {
	dir := t.TempDir()
	l := layout{Dir: dir, Root: filepath.Join(dir, "cfg")}
	if err := os.MkdirAll(filepath.Join(dir, "crt"), 0o700); err != nil {
		t.Fatal(err)
	}
	tb := testTable() // its certificate is sha256:aa
	m := mustParse(t, tb)
	p := &proxy{l: l}
	p.have, p.written = snapshot{m: m}, snapshot{m: m}
	for _, id := range []string{"sha256:aa", "sha256:new"} {
		if err := os.WriteFile(l.pem(id), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p.cleanStalePEMs()
	if _, err := os.Stat(l.pem("sha256:aa")); err != nil {
		t.Errorf("the certificate in force was removed: %v", err)
	}
	if _, err := os.Stat(l.pem("sha256:new")); err == nil {
		t.Error("the certificate of the refused table stayed")
	}
	// before the first apply nothing is in force
	p = &proxy{l: l}
	p.cleanStalePEMs()
	if _, err := os.Stat(l.pem("sha256:aa")); err == nil {
		t.Error("a certificate stayed with no table in force")
	}
}

func TestPEMNameHasNoColon(t *testing.T) {
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	if p := l.pem("sha256:abc"); strings.Contains(strings.TrimPrefix(p, "/run/p"), ":") || !strings.HasSuffix(p, ".pem") {
		t.Errorf("the path %q has a colon: HAProxy reads it as path:line", p)
	}
	if l.pem("sha256:aa") == l.pem("sha256:ab") {
		t.Error("two IDs share a file")
	}
}
