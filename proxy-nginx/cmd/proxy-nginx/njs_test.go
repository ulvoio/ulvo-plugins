package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
)

// The path functions of route.js are a copy of internal/adapter/pathrule in
// another language. This test runs the shared vectors, and a few thousand
// generated inputs, through the njs of the real tool and holds every answer to
// the Go function. It needs the `njs` command line tool and skips without it
// (the Linux test machines have it with nginx's njs package).

const harness = `
import fs from "fs";
import r from "./route.js";
function unh(h) { var s = ""; for (var i = 0; i < h.length; i += 2) { s += String.fromCharCode(parseInt(h.substr(i, 2), 16)); } return s; }
function hx(s) { var o = ""; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); o += (c < 16 ? "0" : "") + c.toString(16); } return o; }
var ops = JSON.parse(fs.readFileSync("%s"));
var out = ops.map(function (o) {
  switch (o.op) {
  case "clean": var c = r.cleanPath(unh(o.raw)); return c === null ? null : hx(c);
  case "amb": return r.ambiguous(unh(o.raw));
  case "cut": return hx(r.cutSegments(unh(o.raw), o.n));
  case "deep": return r.deeperThan(unh(o.raw), o.n);
  case "fold": return hx(r.foldBytes(unh(o.raw)));
  case "out": { var b = r.bytesOut(unh(o.raw)); return typeof b === "string" ? "s:" + hx(b) : "b:" + hx(String.fromCharCode.apply(null, Array.from(b))); }
  case "host": return r.hostKey(unh(o.raw));
  case "up": return hx(r.upstream(unh(o.route), unh(o.rewrite), unh(o.clean), unh(o.query)));
  case "loc": return hx(r.location({ l: unh(o.to), k: o.keep }, unh(o.route), unh(o.clean), unh(o.query)));
  case "addr": {
    var ip = r.parseAddr(o.peer);
    var rt = { al: o.al, dn: o.dn };
    return r.allowed(rt, ip);
  }
  case "basic": { var c = r.basicCredentials(unh(o.raw)); return { kind: c.kind, user: c.user || "" }; }
  case "verify": {
    var c = r.basicCredentials(unh(o.raw));
    return c.kind === "ok" && r.verifyBasic({ k: o.key, u: [[o.user, o.hash]] }, c);
  }
  case "ckey": { var ip = r.parseAddr(o.peer); return r.clientKeys(ip, o.peer); }
  case "win": return r.windowOf(o.unix, o.per);
  case "cookie": { var l = r.cookieFlags(unh(o.raw), { s: o.s, h: o.h, ss: o.ss }); return l === null ? null : hx(l); }
  case "cache": return hx(r.cacheControlPrivate(unh(o.raw), o.present));
  case "pick": return o.cs.map(function (c) { return r.pickStart(o.bw, o.bw ? o.bw.length : o.n, c); });
  case "tier": return r.timeTier({ t: o.t, mx: o.mx, d: o.d }, o.up);
  case "shadow": {
    globalThis.ngx = { shared: { routes: { get: function () { return o.list === null ? undefined : o.list; } } } };
    return r.caseShadowed({ key: "h" }, "/other", -1);
  }
  case "anybasic": return r.anyBasic([unh(o.raw)]);
  case "hashcalls": {
    var cr = require("crypto"), n = 0, orig = cr.createHmac;
    cr.createHmac = function () { n++; return orig.apply(cr, arguments); };
    var c = r.basicCredentials(unh(o.raw));
    var ok = c.kind === "ok" ? r.verifyBasic({ k: o.key, u: [[o.user, o.hash]] }, c) : null;
    cr.createHmac = orig;
    return { calls: n, kind: c.kind, ok: ok };
  }
  }
  return "bad op";
});
console.log(JSON.stringify(out));
`

type njsOp map[string]any

func hx(s string) string { return hex.EncodeToString([]byte(s)) }

func runNJS(t *testing.T, ops []njsOp) []json.RawMessage {
	t.Helper()
	njs, err := exec.LookPath("njs")
	if err != nil {
		t.Skip("no njs command line tool")
	}
	dir := t.TempDir()
	in, _ := json.Marshal(ops)
	if err := os.WriteFile(filepath.Join(dir, "in.json"), in, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "route.js"), routeJS, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "h.js"), []byte(fmt.Sprintf(harness, filepath.Join(dir, "in.json"))), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(njs, filepath.Join(dir, "h.js"))
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("njs: %v\n%s", err, stderr.String())
	}
	var out []json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("njs output: %v\n%.300s", err, stdout.String())
	}
	if len(out) != len(ops) {
		t.Fatalf("njs answered %d of %d", len(out), len(ops))
	}
	return out
}

func loadVectors(t *testing.T) pathrule.Vectors {
	t.Helper()
	data, err := os.ReadFile("../../../sdk/sdktest/testdata/rules15f.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := pathrule.LoadVectors(data)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// generated returns paths and hosts built from the pieces that make a cleaning
// algorithm differ: escapes in both cases, dots, slashes, bad escapes, NUL and
// bytes above 0x7f (valid UTF-8 or not).
func generated(n int) []string {
	pieces := []string{"/", "/", "/", ".", "..", "%2f", "%2F", "%5c", "%5C", "%2e", "%2E", "%25", "%00", "%3b", "%", "%z", "%4",
		"%41", "%c3%a9", "a", "b", "admin", "ab", ";", "\\", "\xc3\xa9", "\xff", "\x80", "%2e%2e", "%252f", "//", "x y"}
	rng := rand.New(rand.NewSource(15))
	out := make([]string, 0, n)
	for range n {
		var b strings.Builder
		if rng.Intn(10) > 0 {
			b.WriteByte('/')
		}
		for k := rng.Intn(9); k >= 0; k-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		out = append(out, b.String())
	}
	return out
}

// generatedPlain returns paths of the bytes that need no decoding, with the
// pieces that make the fast path of cleanPath differ from the slow one: dots in
// and next to names, three dots, trailing slashes, empty segments.
func generatedPlain(n int) []string {
	pieces := []string{"/", "/", "/", "a", "bc", ".x", "x.", "...", "..a", "a..", ".", "..", "-", "_", "~", ";", "\\", "'", "(", "*", "!", "$", "@", "="}
	rng := rand.New(rand.NewSource(21))
	out := make([]string, 0, n)
	for range n {
		var b strings.Builder
		b.WriteByte('/')
		for k := rng.Intn(8); k >= 0; k-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		out = append(out, b.String())
	}
	return out
}

// The helpers of the bounded walk: the first d segments of a key, the test for
// more than n slashes, and the bytes that leave as a Buffer.
func TestNJSBoundedWalkHelpers(t *testing.T) {
	keys := []string{"", "/a", "/a/b", "/a/b/c", "/a/b/c/d/e", strings.Repeat("/a", 500), "/aaaa/bb/c"}
	var ops []njsOp
	for _, k := range keys {
		for d := range 7 {
			ops = append(ops, njsOp{"op": "cut", "raw": hx(k), "n": d}, njsOp{"op": "deep", "raw": hx(k), "n": d})
		}
	}
	strs := []string{"plain", "/a?q=1", "é", "q=\xc3\xa9&r=\xff", "\x80", "\xe2\x82\xac", ""}
	for _, s := range strs {
		ops = append(ops, njsOp{"op": "out", "raw": hx(s)})
	}
	out := runNJS(t, ops)
	i := 0
	for _, k := range keys {
		for d := range 7 {
			wantCut := k
			if strings.Count(k, "/") > d {
				// the first d segments: cut before the (d+1)th slash
				idx, n := -1, 0
				for j := range len(k) {
					if k[j] == '/' {
						if n == d {
							idx = j
							break
						}
						n++
					}
				}
				wantCut = k[:idx]
			}
			if string(out[i]) != `"`+hx(wantCut)+`"` {
				t.Errorf("cutSegments(%.20q, %d): njs %s, want %q", k, d, out[i], wantCut)
			}
			if want := strings.Count(k, "/") > d; string(out[i+1]) != fmt.Sprint(want) {
				t.Errorf("deeperThan(%.20q, %d): njs %s, want %v", k, d, out[i+1], want)
			}
			i += 2
		}
	}
	for _, s := range strs {
		// a byte string with a byte above 0x7F leaves as the same bytes in a Buffer; the rest as a string
		high := false
		for j := range len(s) {
			high = high || s[j] >= 0x80
		}
		want := `"s:` + hx(s) + `"`
		if high {
			want = `"b:` + hx(s) + `"`
		}
		if string(out[i]) != want {
			t.Errorf("bytesOut(%q): njs %s, want %s", s, out[i], want)
		}
		i++
	}
}

func TestNJSPathFunctionsEqualPathrule(t *testing.T) {
	v := loadVectors(t)
	var raws []string
	for _, c := range v.Clean {
		raws = append(raws, c.Raw)
	}
	gen := generated(3000)
	gen = append(gen, generatedPlain(3000)...) // the fast path of cleanPath: plain bytes, no escape, no dot segment
	raws = append(raws, gen...)
	var ops []njsOp
	for _, r := range raws {
		ops = append(ops, njsOp{"op": "clean", "raw": hx(r)}, njsOp{"op": "amb", "raw": hx(r)})
	}
	var hosts []string
	for _, h := range v.Hosts {
		hosts = append(hosts, h.Raw)
	}
	hostPieces := []string{"a", "B", ".", ":", "80", "99999", "[::1]", "-", "_", "é", "x.example.com", "ex ample", "a..b", "1.2.3.4", "A.Shop.TEST.", "\x00"}
	rng := rand.New(rand.NewSource(7))
	for range 1500 {
		var b strings.Builder
		for k := rng.Intn(5); k >= 0; k-- {
			b.WriteString(hostPieces[rng.Intn(len(hostPieces))])
		}
		hosts = append(hosts, b.String())
	}
	for _, h := range hosts {
		ops = append(ops, njsOp{"op": "host", "raw": hx(h)})
	}
	for _, e := range v.Encode {
		ops = append(ops, njsOp{"op": "up", "route": hx(e.Route), "rewrite": hx(e.Rewrite), "clean": hx(e.Clean), "query": hx(e.Query)})
	}
	for _, l := range v.Locations {
		ops = append(ops, njsOp{"op": "loc", "to": hx(l.To), "keep": l.KeepPath, "route": hx(l.Route), "clean": hx(l.Clean), "query": hx(l.Query)})
	}
	// encode and location over cleaned generated paths too
	var cleaned []string
	for _, r := range gen {
		if c, ok := pathrule.CleanPath(r); ok {
			cleaned = append(cleaned, c)
		}
	}
	routes := []string{"", "/a", "/admin", "/x/y"}
	for i, c := range cleaned {
		route := routes[i%len(routes)]
		if !strings.HasPrefix(c, route) {
			continue
		}
		q := []string{"", "a=1", "a=b&c=%20d"}[i%3]
		rewrite := []string{"", "/", "/bubu", "/bubu/deep"}[i%4]
		ops = append(ops, njsOp{"op": "up", "route": hx(route), "rewrite": hx(rewrite), "clean": hx(c), "query": hx(q)})
		to := []string{"/", "/new", "https://example.com", "https://example.com:8443/x/", "http://h.test/p"}[i%5]
		ops = append(ops, njsOp{"op": "loc", "to": hx(to), "keep": i%2 == 0, "route": hx(route), "clean": hx(c), "query": hx(q)})
	}
	out := runNJS(t, ops)

	fails := 0
	bad := func(format string, args ...any) {
		if fails++; fails <= 20 {
			t.Errorf(format, args...)
		}
	}
	for i, op := range ops {
		var got json.RawMessage = out[i]
		switch op["op"] {
		case "clean":
			raw, _ := hex.DecodeString(op["raw"].(string))
			want, ok := pathrule.CleanPath(string(raw))
			var g *string
			_ = json.Unmarshal(got, &g)
			switch {
			case !ok && g != nil:
				bad("clean %q: njs %s, want invalid", raw, got)
			case ok && (g == nil || *g != hx(want)):
				bad("clean %q: njs %s, want %q", raw, got, want)
			}
		case "amb":
			raw, _ := hex.DecodeString(op["raw"].(string))
			if want := pathrule.Ambiguous(string(raw)); string(got) != fmt.Sprint(want) {
				bad("ambiguous %q: njs %s, want %v", raw, got, want)
			}
		case "host":
			raw, _ := hex.DecodeString(op["raw"].(string))
			want, ok := pathrule.HostKey(string(raw))
			var g *string
			_ = json.Unmarshal(got, &g)
			if (g == nil) == ok || (ok && *g != want) {
				bad("host %q: njs %s, want %q %v", raw, got, want, ok)
			}
		case "up":
			var g string
			_ = json.Unmarshal(got, &g)
			d := func(k string) string { b, _ := hex.DecodeString(op[k].(string)); return string(b) }
			if want := pathrule.Upstream(d("route"), d("rewrite"), d("clean"), d("query")); g != hx(want) {
				bad("upstream %q %q %q %q: njs %s, want %q", d("route"), d("rewrite"), d("clean"), d("query"), got, want)
			}
		case "loc":
			var g string
			_ = json.Unmarshal(got, &g)
			d := func(k string) string { b, _ := hex.DecodeString(op[k].(string)); return string(b) }
			a := pathrule.Answer{Status: 302, Location: d("to"), KeepPath: op["keep"].(bool)}
			if want := pathrule.Location(a, d("route"), d("clean"), d("query")); g != hx(want) {
				bad("location %q keep %v %q %q %q: njs %s, want %q", d("to"), a.KeepPath, d("route"), d("clean"), d("query"), got, want)
			}
		}
	}
	// the vectors' own expectations, straight
	n := len(v.Clean) * 2
	for i, c := range v.Clean {
		var g *string
		_ = json.Unmarshal(out[2*i], &g)
		if c.OK != (g != nil) || (c.OK && *g != hx(c.Clean)) {
			t.Errorf("vector clean %q: njs %s, vector %q %v", c.Raw, out[2*i], c.Clean, c.OK)
		}
		if string(out[2*i+1]) != fmt.Sprint(c.Ambiguous) {
			t.Errorf("vector ambiguous %q: njs %s, vector %v", c.Raw, out[2*i+1], c.Ambiguous)
		}
	}
	n += 2 * len(gen)
	for i, h := range v.Hosts {
		var g *string
		_ = json.Unmarshal(out[n+i], &g)
		if h.OK != (g != nil) || (h.OK && *g != h.Key) {
			t.Errorf("vector host %q: njs %s, vector %q %v", h.Raw, out[n+i], h.Key, h.OK)
		}
	}
	n += len(hosts)
	for i, e := range v.Encode {
		var g string
		_ = json.Unmarshal(out[n+i], &g)
		if g != hx(e.Upstream) {
			t.Errorf("vector upstream %v: njs %s, vector %q", e, out[n+i], e.Upstream)
		}
	}
	n += len(v.Encode)
	for i, l := range v.Locations {
		var g string
		_ = json.Unmarshal(out[n+i], &g)
		if g != hx(l.Location) {
			t.Errorf("vector location %v: njs %s, vector %q", l, out[n+i], l.Location)
		}
	}
}

func TestNJSAddressChecksEqualPathrule(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	randAddr := func() netip.Addr {
		switch rng.Intn(4) {
		case 0:
			var b [4]byte
			for i := range b {
				b[i] = byte(rng.Intn(4)) // small values so that ranges often cover them
			}
			return netip.AddrFrom4(b)
		case 1:
			var b [16]byte
			for i := range b {
				b[i] = byte(rng.Intn(3))
			}
			return netip.AddrFrom16(b)
		case 2:
			var b [4]byte
			for i := range b {
				b[i] = byte(rng.Intn(4))
			}
			return netip.AddrFrom16(netip.AddrFrom4(b).As16()) // v4-mapped
		}
		return netip.MustParseAddr([]string{"::1", "127.0.0.1", "127.0.0.2", "::ffff:127.0.0.1", "2001:db8::1", "fe80::1"}[rng.Intn(6)])
	}
	randRanges := func() []string {
		var l []string
		for range rng.Intn(4) {
			a := randAddr().Unmap()
			p := netip.PrefixFrom(a, rng.Intn(a.BitLen()+1)).Masked()
			l = append(l, p.String())
		}
		return l
	}
	type c struct {
		peer      netip.Addr
		allow, dn []string
	}
	var cases []c
	var ops []njsOp
	for range 3000 {
		x := c{randAddr(), randRanges(), randRanges()}
		cases = append(cases, x)
		al, err := rangeRecs(x.allow)
		if err != nil {
			t.Fatal(err)
		}
		dn, err := rangeRecs(x.dn)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, njsOp{"op": "addr", "peer": x.peer.String(), "al": al, "dn": dn})
	}
	out := runNJS(t, ops)
	fails := 0
	for i, x := range cases {
		allow, _ := pathrule.ParseRanges(x.allow)
		deny, _ := pathrule.ParseRanges(x.dn)
		want := pathrule.Allowed(len(allow) > 0, allow, deny, pathrule.Peer(x.peer))
		if string(out[i]) != fmt.Sprint(want) {
			if fails++; fails <= 20 {
				t.Errorf("peer %s allow %v deny %v: njs %s, want %v", x.peer, x.allow, x.dn, out[i], want)
			}
		}
	}
}

// Round 15f-2: the functions of the password, the lock, the rate, the cookie
// flags and the cache rule are held to the shared vectors.
func TestNJSAuthAndLimitFunctionsEqualPathrule(t *testing.T) {
	v := loadVectors(t)
	var ops []njsOp
	for _, b := range v.Basic {
		ops = append(ops, njsOp{"op": "basic", "raw": hx(b.Header)})
	}
	for _, h := range v.AuthHash {
		hdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(h.User+":"+h.Password))
		ops = append(ops, njsOp{"op": "verify", "raw": hx(hdr), "key": h.Key, "user": h.User, "hash": h.Hash},
			njsOp{"op": "verify", "raw": hx(hdr), "key": h.Key, "user": h.User, "hash": strings.Repeat("0", 64)})
	}
	for _, c := range v.ClientKey {
		ops = append(ops, njsOp{"op": "ckey", "peer": c.Peer})
	}
	for _, w := range v.Window {
		ops = append(ops, njsOp{"op": "win", "unix": w.Unix, "per": w.Per})
	}
	for _, c := range v.Cookie {
		ops = append(ops, njsOp{"op": "cookie", "raw": hx(c.Line), "s": c.Flags.Secure, "h": c.Flags.HTTPOnly, "ss": c.Flags.SameSite})
	}
	for _, c := range v.Cache {
		ops = append(ops, njsOp{"op": "cache", "raw": hx(c.In), "present": c.Present})
	}
	out := runNJS(t, ops)
	i := 0
	next := func() string { s := string(out[i]); i++; return s }
	for _, b := range v.Basic {
		var got struct{ Kind, User string }
		if err := json.Unmarshal([]byte(next()), &got); err != nil {
			t.Fatal(err)
		}
		if got.Kind != b.Kind || (b.Kind == "ok" && got.User != b.User) {
			t.Errorf("basic %q: njs %v, want %s %q", b.Header, got, b.Kind, b.User)
		}
	}
	for _, h := range v.AuthHash {
		if s := next(); s != "true" {
			t.Errorf("verify %s: njs says %s for the right password", h.User, s)
		}
		if s := next(); s != "false" {
			t.Errorf("verify %s: njs says %s for a wrong hash", h.User, s)
		}
	}
	for _, c := range v.ClientKey {
		var got struct{ K64, K48 string }
		if err := json.Unmarshal([]byte(next()), &got); err != nil {
			t.Fatal(err)
		}
		if got.K64 != c.K64 || got.K48 != c.K48 {
			t.Errorf("client key %s: njs %v, want %s %s", c.Peer, got, c.K64, c.K48)
		}
	}
	for _, w := range v.Window {
		var got struct {
			N     int64
			Retry int
		}
		if err := json.Unmarshal([]byte(next()), &got); err != nil {
			t.Fatal(err)
		}
		if got.N != w.N || got.Retry != w.RetryAfter {
			t.Errorf("window %d/%d: njs %v, want %d %d", w.Unix, w.Per, got, w.N, w.RetryAfter)
		}
	}
	for _, c := range v.Cookie {
		want := `null`
		if c.OK {
			want = `"` + hx(c.Out) + `"`
		}
		if got := next(); got != want {
			t.Errorf("cookie %q %+v: njs %s, want %s", c.Line, c.Flags, got, want)
		}
	}
	for _, c := range v.Cache {
		if got, want := next(), `"`+hx(c.Out)+`"`; got != want {
			t.Errorf("cache %q (%v): njs %s, want %s", c.In, c.Present, got, want)
		}
	}
	t.Logf("%d basic, %d hash, %d client key, %d window, %d cookie, %d cache vectors", len(v.Basic), len(v.AuthHash), len(v.ClientKey), len(v.Window), len(v.Cookie), len(v.Cache))
}

// The configuration has no core dump (the worker's memory holds keys, hashes
// and Authorization headers) and no environment line for a hook.
func TestConfigHasNoCoreAndNoHooksInProduction(t *testing.T) {
	cp, err := confFor("/run/x", "/m.so", []listenSpec{{Addr: netip.MustParseAddrPort("127.0.0.1:80")}, {Addr: netip.MustParseAddrPort("127.0.0.1:443"), TLS: true}}, testTable(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	text := cp.text()
	if !strings.Contains(text, "worker_rlimit_core 0;") {
		t.Error("worker_rlimit_core 0 is missing")
	}
	if strings.Contains(text, "PODOS_TEST_BUILD") || strings.Contains(text, "env ") {
		t.Error("the configuration has an env line")
	}
}

// The text of route.js that is embedded (the source) has no hook in any build,
// and the one that runs has none in a product build: the hooks come from the
// marker comments, in a build with the tag podostest only.
func TestProductRouteJSHasNoHook(t *testing.T) {
	for _, bad := range []string{"hook(", "PODOS_TEST_BUILD", "TESTBUILD", "process.env"} {
		if bytes.Contains(routeSrc, []byte(bad)) {
			t.Errorf("the embedded route.js contains %q", bad)
		}
	}
	for _, m := range []string{"/*H def*/", "/*H throw*/", "/*H lose*/"} {
		if !bytes.Contains(routeSrc, []byte(m)) {
			t.Errorf("the embedded route.js has no marker %s", m)
		}
	}
	if hooksBuilt {
		if !bytes.Contains(routeJS, []byte("hook(' throw');")) || bytes.Contains(routeJS, []byte("/*H ")) {
			t.Error("the test build's route.js lacks its hooks or still has a marker")
		}
		return
	}
	if !bytes.Equal(routeJS, routeSrc) {
		t.Error("a product build runs another text than the embedded route.js")
	}
	if bytes.Contains(routeJS, []byte("throw new Error(ngx.shared.hosts")) {
		t.Error("the product route.js has the code of a hook")
	}
}
