package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

func testLimits() sdk.ProxyLimits {
	return sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120, BodyIdleTimeoutSeconds: 60,
		DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32}
}

func testTable() sdk.ProxyTable {
	return sdk.ProxyTable{
		DaemonBackend: "10.90.0.1:7891", Limits: testLimits(),
		Hosts: []sdk.ProxyHost{
			{Host: "app.example.com", TLS: "on", Certificate: "sha256:aa", RedirectHTTPS: true, HSTS: true},
			{Host: "*.wild.example.com", TLS: "off"},
		},
		Routes: []sdk.ProxyRoute{
			{ID: "r-1", Host: "app.example.com", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.2:8080"}, {Addr: "[fd00::5]:8080"}}, MaxBodyBytes: 1 << 20, ResponseTimeoutSeconds: 30, SecurityHeaders: "default"},
			{ID: "r-api", Host: "app.example.com", Path: "/api/", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.3:8080"}}, SecurityHeaders: "strict"},
			{ID: "r-acme", Host: "", Path: "/.well-known/acme-challenge/", ToDaemon: "acme", PlainOnly: true},
			{ID: "r-d", Host: "*.wild.example.com", Path: "/", ToDaemon: "server", AllowPlainHTTP: true},
		},
		StripHeaders: []string{"X-Real-IP", "forwarded", "x-request-id"},
	}
}

func testListeners() []listenSpec {
	return []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true}}
}

func mustParse(t testing.TB, tb sdk.ProxyTable) *model {
	t.Helper()
	m, err := parse(tb)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTextHasTheRules(t *testing.T) {
	m := mustParse(t, testTable())
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	f := m.text(l, testListeners(), true)
	cfg := f.cfg()
	for _, want := range []string{
		"nbthread 1", "maxconn 8192", "hard-stop-after 1h", "tune.bufsize 33792", "tune.maxrewrite 1024", "tune.http.maxhdr 100",
		"tune.h2.fe.max-concurrent-streams 32", "ssl-min-ver TLSv1.2 no-tls-tickets", "stats socket /run/p/rt.sock mode 600 level admin",
		"bind fd@3", "bind fd@4 ssl crt-list /run/p/cfg/crt.list strict-sni alpn h2,http/1.1",
		"retries 2", "option redispatch 1", "retry-on conn-failure", "balance roundrobin",
		"backend r_r-1 from routes", "server 10.88.0.2:8080 10.88.0.2:8080", "server fd00::5:8080 [fd00::5]:8080",
		"backend daemon from routes", "server daemon 10.90.0.1:7891",
		"http-request del-header x-real-ip", "http-request del-header forwarded", "http-request del-header _ -m sub",
		"http-request set-header X-Forwarded-For %[var(txn.client)]",
		"lua-load /run/p/cfg/podos.lua", "expose-experimental-directives",
		"http-request do-log", "log-steps close", "log /run/p/log.sock len 8192 format raw local0", "defaults fdef", "defaults routes",
		"http-request return status 400 content-type text/plain string \"bad request\\n\" if { req.hdr_cnt(http2-settings) gt 0 }",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("configuration lacks %q", want)
		}
	}
	// x-request-id is ours: no strip line for it beyond our own set-header
	if strings.Contains(cfg, "del-header x-request-id") {
		t.Errorf("strip line for a header the configuration sets itself")
	}
	for _, bad := range []string{"add-header", "accept-unsafe-violations-in-http-request", "http-reuse always", "stats uri", "master-worker"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("configuration holds %q", bad)
		}
	}
	// M2 (15f-1): the CONNECT refusal is the first rule of both frontends; S4:
	// the podos- refusal is the second
	for _, fe := range []string{"frontend fe_http", "frontend fe_https"} {
		i := strings.Index(cfg, fe)
		rules := strings.Split(cfg[i:], "\n")
		var first []string
		for _, ln := range rules[1:] {
			if s := strings.TrimSpace(ln); strings.HasPrefix(s, "http-request") {
				first = append(first, s)
				if len(first) == 2 {
					break
				}
			}
		}
		if len(first) < 2 || !strings.Contains(first[0], "{ method CONNECT }") || !strings.Contains(first[0], "status 405") {
			t.Errorf("%s: first http-request rule is %q, want the 405 for CONNECT", fe, first)
		}
		if len(first) < 2 || !strings.Contains(first[1], "podos-") || !strings.Contains(first[1], "status 400") {
			t.Errorf("%s: second http-request rule is %q", fe, first)
		}
	}
	// HSTS only on the TLS frontend
	httpPart := cfg[strings.Index(cfg, "frontend fe_http from"):strings.Index(cfg, "frontend fe_https")]
	if strings.Contains(httpPart, "Strict-Transport-Security") || strings.Contains(httpPart, "http-request redirect") == false {
		t.Errorf("plain frontend: no HSTS, and a 308 redirect expected")
	}
}

func TestMaps(t *testing.T) {
	m := mustParse(t, testTable())
	f := m.text(layout{Dir: "/d", Root: "/d/cfg"}, testListeners(), true)
	eq := func(name, want string) {
		t.Helper()
		if got := f.Maps[name]; got != want {
			t.Errorf("%s.map:\n%s\nwant:\n%s", name, got, want)
		}
	}
	eq("hosts", "*.wild.example.com x\napp.example.com xrht\n") // t: the host has TLS (a password is never asked on port 80 there)
	eq("route80", "app.example.com/ r-1\napp.example.com/api/ r-api\n*.wild.example.com/ r-d\n")
	eq("route443", "app.example.com/ r-1\napp.example.com/api/ r-api\n") // wild host has TLS off
	eq("acme", "/.well-known/acme-challenge/ r-acme\n")
	eq("plainok", "r-acme 1\nr-d 1\n")
	eq("daemon", "r-acme acme\nr-d server\n")
	eq("sec", "r-1 d\nr-acme d\nr-api s\nr-d d\n")
	eq("body", "r-1 1048576\nr-acme 0\nr-api 0\nr-d 0\n")
	// a service route without a timeout gets the core's default of 60 s; the routes to the daemon keep the long one
	eq("timeout", "r-1 30000\nr-acme 3600000\nr-api 60000\nr-d 3600000\n")
	if got, want := f.CrtList, "/d/crt/sha256_aa.pem app.example.com\n"; got != want {
		t.Errorf("crt.list %q want %q", got, want)
	}
	empty := mustParse(t, sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Limits: testLimits()})
	if got := empty.text(layout{Dir: "/d", Root: "/d/cfg"}, testListeners(), true).CrtList; got != "/d/ph.pem placeholder.invalid\n" {
		t.Errorf("empty crt.list: %q", got)
	}
}

func TestParseRefusesWholeTable(t *testing.T) {
	bad := map[string]func(*sdk.ProxyTable){
		"host with blank":        func(t *sdk.ProxyTable) { t.Hosts[0].Host = "a b.example.com" },
		"host starting with !":   func(t *sdk.ProxyTable) { t.Hosts[1].Host = "!a.example.com" },
		"host starting with #":   func(t *sdk.ProxyTable) { t.Hosts[1].Host = "#a.example.com" },
		"empty host":             func(t *sdk.ProxyTable) { t.Hosts[1].Host = "" },
		"route id with newline":  func(t *sdk.ProxyTable) { t.Routes[1].ID = "r-1\nbackend x" },
		"route id empty":         func(t *sdk.ProxyTable) { t.Routes[1].ID = "" },
		"duplicate id":           func(t *sdk.ProxyTable) { t.Routes[1].ID = "r-1" },
		"path with space":        func(t *sdk.ProxyTable) { t.Routes[1].Path = "/a b/" },
		"path with semicolon":    func(t *sdk.ProxyTable) { t.Routes[1].Path = "/a;b/" },
		"path with line break":   func(t *sdk.ProxyTable) { t.Routes[1].Path = "/a\nb/" },
		"path with control char": func(t *sdk.ProxyTable) { t.Routes[1].Path = "/a\x01/" },
		"path with hash":         func(t *sdk.ProxyTable) { t.Routes[1].Path = "/a#/" },
		"path without slash":     func(t *sdk.ProxyTable) { t.Routes[1].Path = "api" },
		"backend not an address": func(t *sdk.ProxyTable) { t.Routes[1].Backends[0].Addr = "10.0.0.1" },
		"backend with a zone":    func(t *sdk.ProxyTable) { t.Routes[1].Backends[0].Addr = "[fe80::1%eth0]:80" },
		"backend injection":      func(t *sdk.ProxyTable) { t.Routes[1].Backends[0].Addr = "10.0.0.1:80 check; shutdown" },
		"daemon backend":         func(t *sdk.ProxyTable) { t.DaemonBackend = "evil" },
		"unknown to_daemon":      func(t *sdk.ProxyTable) { t.Routes[3].ToDaemon = "shell" },
		"backends and daemon":    func(t *sdk.ProxyTable) { t.Routes[3].Backends = t.Routes[0].Backends },
		"security headers":       func(t *sdk.ProxyTable) { t.Routes[0].SecurityHeaders = "all" },
		"certificate id":         func(t *sdk.ProxyTable) { t.Hosts[0].Certificate = "../x" },
		"certificate id blank":   func(t *sdk.ProxyTable) { t.Hosts[0].Certificate = "a b" },
		"tls on without cert":    func(t *sdk.ProxyTable) { t.Hosts[0].Certificate = "" },
		"tls value":              func(t *sdk.ProxyTable) { t.Hosts[0].TLS = "maybe" },
		"strip header name":      func(t *sdk.ProxyTable) { t.StripHeaders = []string{"x\ny"} },
		"limits zero":            func(t *sdk.ProxyTable) { t.Limits.IdleTimeoutSeconds = 0 },
		"header bytes too big":   func(t *sdk.ProxyTable) { t.Limits.HeaderBytes = 1 << 20 },
		"streams too many":       func(t *sdk.ProxyTable) { t.Limits.HTTP2MaxStreams = 5000 },
		"hostless not plain":     func(t *sdk.ProxyTable) { t.Routes[2].PlainOnly = false },
		"hostless root":          func(t *sdk.ProxyTable) { t.Routes[2].Path = "/" },
		"same host and path":     func(t *sdk.ProxyTable) { t.Routes[1].Path = "/" },
		"negative body":          func(t *sdk.ProxyTable) { t.Routes[0].MaxBodyBytes = -1 },
	}
	for name, mut := range bad {
		tb := testTable()
		mut(&tb)
		if _, err := parse(tb); err == nil {
			t.Errorf("%s: the table was accepted", name)
		}
	}
	if _, err := parse(testTable()); err != nil {
		t.Fatal(err)
	}
}

// HTTP/2 needs a tune.bufsize of 16384 in HAProxy: a smaller header_bytes is
// refused with a reason that names the floor, and the floor itself is accepted
// and written as that bufsize.
func TestHeaderBytesFloor(t *testing.T) {
	tb := testTable()
	tb.Limits.HeaderBytes = minHeaderBytes - 1
	_, err := parse(tb)
	if err == nil || !strings.Contains(err.Error(), "15360") || !strings.Contains(err.Error(), "16384") {
		t.Fatalf("header_bytes under the floor: %v", err)
	}
	tb.Limits.HeaderBytes = minHeaderBytes
	m, err := parse(tb)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.text(layout{Root: "/r", Dir: "/r"}, testListeners(), true).Head; !strings.Contains(got, "tune.bufsize 16384\n") {
		t.Errorf("the floor does not give a bufsize of 16384")
	}
}

func TestWriteFilesModes(t *testing.T) {
	dir := t.TempDir()
	l := layout{Dir: dir, Root: filepath.Join(dir, "cfg")}
	if err := cleanDir(dir); err != nil {
		t.Fatal(err)
	}
	m := mustParse(t, testTable())
	if err := writeFiles(l, m.text(l, testListeners(), true)); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(l.pem("x"), []byte("k")); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || p == dir {
			return err
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", p, fi.Mode().Perm(), want)
		}
		return nil
	})
	if err := cleanDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.pem("x")); err == nil {
		t.Errorf("a PEM survived the clean start")
	}
}

func testCert(t testing.TB, names ...string) (chain, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestCleanPEM(t *testing.T) {
	chain, key := testCert(t, "a.example.com")
	out, err := cleanPEM(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "BEGIN CERTIFICATE") || !strings.Contains(string(out), "BEGIN PRIVATE KEY") || strings.Contains(string(out), "\n\n") {
		t.Errorf("unexpected output:\n%s", out)
	}
	for name, c := range map[string][2]string{
		"command after the chain": {chain + "\nshow info\n", key},
		"key in the chain":        {chain + key, key},
		"two keys":                {chain, key + key},
		"private key as chain":    {key, key},
		"no certificate":          {"", key},
		"no key":                  {chain, ""},
		"garbage key":             {chain, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		"other block type":        {chain, "-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n"},
	} {
		if _, err := cleanPEM(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a blank line inside the key's text is not passed on
	if out, err := cleanPEM(chain, strings.Replace(key, "\n", "\n\n", 1)); err == nil && strings.Contains(string(out), "\n\n") {
		t.Errorf("a blank line reached the output")
	}
	// text before a block is dropped, never passed on
	out, err = cleanPEM("hello\n"+chain, "x\n"+key)
	if err != nil || strings.Contains(string(out), "hello") {
		t.Errorf("text outside a block: %v %q", err, out)
	}
}

// TestWriteSample writes a complete configuration for `haproxy -c` (set
// PODOS_GEN_OUT to an empty directory): the check on a real HAProxy.
func TestWriteSample(t *testing.T) {
	out := os.Getenv("PODOS_GEN_OUT")
	if out == "" {
		t.Skip("PODOS_GEN_OUT is not set")
	}
	l := layout{Dir: out, Root: filepath.Join(out, "cfg")}
	if err := cleanDir(out); err != nil {
		t.Fatal(err)
	}
	m := parseSplit(t, ruleTable()) // every kind of rule is in the sample
	chain, key := testCert(t, "app.example.com")
	pemData, err := cleanPEM(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile(l.pem("sha256:aa"), pemData); err != nil {
		t.Fatal(err)
	}
	if err := writeFiles(l, m.text(l, testListeners(), true)); err != nil {
		t.Fatal(err)
	}
	empty := mustParse(t, sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Limits: testLimits()})
	l2 := layout{Dir: out, Root: filepath.Join(out, "empty")}
	c2, k2 := testCert(t, "placeholder.invalid")
	ph, _ := cleanPEM(c2, k2)
	_ = writeFile(l2.placeholder(), ph)
	if err := writeFiles(l2, empty.text(l2, testListeners(), true)); err != nil {
		t.Fatal(err)
	}
}
