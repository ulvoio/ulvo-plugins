//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-1, fix round: the Lua script of the configuration (lua.go) on the
// REAL HAProxy. A small frontend takes a record and a peer from request
// headers and runs the very actions the frontends run (podos_gate,
// podos_answer), so the records, the peers and the memory are the real ones;
// a debug action (podos_mem, here only) reports the state's memory.
//
//	TestLuaMemoryAtTheCaps    M3: records of a table at the caps, every one asked
//	                          over several rounds, inside tune.lua.maxmem, with
//	                          the memory it needs measured
//	TestLuaFailsClosed        M3: a Lua failure is a 503, never a pass
//	TestLuaRangesAgainstGo    L: random ranges and peers against pathrule

const luaDebug = `
core.register_action("podos_mem", { "http-req" }, function(txn)
  local before = collectgarbage("count")
  collectgarbage("collect")
  txn:set_var("txn.memres", string.format("%.0f %.0f", before, collectgarbage("count")))
end)
`

type luaRig struct {
	t      *testing.T
	port   int
	stderr *lockedLog
	conn   net.Conn
	br     *bufio.Reader
}

type lockedLog struct {
	mu sync.Mutex
	sb strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb.Write(p)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.sb.String() }

// startLuaRig starts HAProxy with the script of the configuration (plus the
// debug action) and maxmem MiB for it. The frontend rules are those of conf.go
// for the gate, the answer and the fail-closed answers.
func startLuaRig(t *testing.T, maxmem int, lua string) *luaRig {
	bin := proxyBin(t)
	port := freePort(t)
	dir := t.TempDir()
	luaFile := filepath.Join(dir, "podos.lua")
	if err := os.WriteFile(luaFile, []byte(lua+luaDebug), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "global\n    nbthread 1\n    tune.lua.maxmem %d\n    tune.lua.bool-sample-conversion normal\n    lua-load %s\n    tune.bufsize 65536\n    tune.maxrewrite 1024\n", maxmem, luaFile)
	fmt.Fprintf(&b, "defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 5s\n")
	fmt.Fprintf(&b, "frontend f\n    bind 127.0.0.1:%d\n", port)
	r := func(s string) { b.WriteString("    " + s + "\n") }
	ret := func(status int, text, cond string) string {
		return fmt.Sprintf(`http-request return status %d content-type text/plain string "%s\n" %s`, status, text, cond)
	}
	r(`http-request set-var(txn.ac) req.fhdr(x-ac) if { req.fhdr(x-ac) -m found }`)
	r(`http-request set-var(txn.pr) req.fhdr(x-peer) if { req.fhdr(x-peer) -m found }`)
	r(`http-request set-var(txn.an) req.fhdr(x-an) if { req.fhdr(x-an) -m found }`)
	r(`http-request set-var(txn.hd) req.fhdr(x-hd) if { req.fhdr(x-hd) -m found }`)
	r(`http-request lua.podos_mem if { path /mem }`)
	r(`http-request return status 200 content-type text/plain lf-string "%[var(txn.memres)]" if { path /mem }`)
	// the lines of conf.go, in their order
	r(`http-request lua.podos_gate if { var(txn.ac) -m found }`)
	r(ret(503, "service unavailable", `if { var(txn.ac) -m found } !{ var(txn.ok) -m found }`))
	r(`http-request lua.podos_answer if { var(txn.an) -m found }`)
	r(ret(503, "service unavailable", `if { var(txn.an) -m found }`))
	r(`http-request return status 200 content-type text/plain string "ok\n"`)
	cfg := filepath.Join(dir, "h.cfg")
	if err := os.WriteFile(cfg, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-c", "-f", cfg).CombinedOutput(); err != nil || strings.Contains(string(out), "WARNING") {
		t.Fatalf("haproxy -c: %v\n%s", err, out)
	}
	cmd := exec.Command(bin, "-db", "-f", cfg)
	rig := &luaRig{t: t, port: port, stderr: &lockedLog{}}
	cmd.Stderr = rig.stderr
	cmd.Stdout = rig.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if rig.conn != nil {
			rig.conn.Close()
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			return rig
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("haproxy did not listen")
	return nil
}

// ask sends one request on the rig's keep-alive connection.
func (g *luaRig) ask(path string, hdr map[string]string) (int, string) {
	g.t.Helper()
	for try := 0; try < 2; try++ {
		if g.conn == nil {
			c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", g.port))
			if err != nil {
				g.t.Fatal(err)
			}
			g.conn, g.br = c, bufio.NewReaderSize(c, 1<<16)
		}
		_ = g.conn.SetDeadline(time.Now().Add(10 * time.Second))
		var b strings.Builder
		fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: x\r\n", path)
		for k, v := range hdr {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
		b.WriteString("\r\n")
		if _, err := io.WriteString(g.conn, b.String()); err == nil {
			if st, body, err := readAnswer(g.br); err == nil {
				return st, body
			}
		}
		g.conn.Close()
		g.conn = nil
	}
	g.t.Fatalf("no answer for %s", path)
	return 0, ""
}

func readAnswer(br *bufio.Reader) (int, string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	var st int
	fmt.Sscanf(line, "HTTP/1.1 %d", &st)
	n := 0
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		if h == "\r\n" {
			break
		}
		if k, v, ok := strings.Cut(h, ":"); ok && strings.EqualFold(k, "content-length") {
			fmt.Sscanf(strings.TrimSpace(v), "%d", &n)
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return 0, "", err
	}
	return st, string(body), nil
}

func (g *luaRig) mem() (before, live int) {
	st, body := g.ask("/mem", nil)
	if st != 200 {
		g.t.Fatalf("/mem: %d", st)
	}
	fmt.Sscanf(body, "%d %d", &before, &live)
	return
}

// recordsAtTheCaps builds the rule records of the table of the review through
// the real encoder (buildRules): 250 routes with three response headers of
// 1,900 bytes that are all escaped, 200 with 32 allow and 32 deny ranges, and
// 100 redirects with a 2 KiB target and a header.
type capRecord struct {
	ac, hd, an string
	wantPeer   int // status for the peer 127.0.0.1
}

func recordsAtTheCaps(t *testing.T) []capRecord {
	rnd := rand.New(rand.NewSource(15))
	lim := sdk.ProxyLimits{HeaderBytes: 32768}
	sym := func(n int) string {
		const set = "!#$%&'()*+,-./:;<=>?@[]^_{|}~ "
		b := make([]byte, n)
		for i := range b {
			b[i] = set[rnd.Intn(len(set))]
		}
		return string(b)
	}
	ranges := func(n int, with string) []string {
		var out []string
		for len(out) < n {
			if rnd.Intn(2) == 0 {
				a := netip.AddrFrom4([4]byte{byte(11 + rnd.Intn(100)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))})
				out = append(out, netip.PrefixFrom(a, 9+rnd.Intn(24)).Masked().String())
			} else {
				var b [16]byte
				rnd.Read(b[:])
				b[0], b[1] = 0x20, 0x01
				out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), 17+rnd.Intn(110)).Masked().String())
			}
		}
		if with != "" {
			out[rnd.Intn(len(out))] = with
		}
		return out
	}
	build := func(r sdk.ProxyRoute) rules {
		out, field, err := buildRules(r, "/x", lim)
		if err != nil {
			t.Fatalf("buildRules (%s): %v", field, err)
		}
		return out
	}
	var out []capRecord
	for i := 0; i < 250; i++ {
		hs := &sdk.ProxyHeaders{}
		for k := 0; k < 3; k++ {
			hs.Set = append(hs.Set, [2]string{fmt.Sprintf("X-Pad-%d-%d", i, k), sym(1900)})
		}
		out = append(out, capRecord{hd: build(sdk.ProxyRoute{ResponseHeaders: hs}).Hdr, an: "200;0;0;OK;;;", wantPeer: 200})
	}
	for i := 0; i < 200; i++ {
		r := build(sdk.ProxyRoute{Allow: ranges(32, "127.0.0.0/8"), AllowSet: true, Deny: ranges(32, "127.0.0.0/8")})
		out = append(out, capRecord{ac: r.Addr, wantPeer: 403})
	}
	for i := 0; i < 50; i++ {
		r := build(sdk.ProxyRoute{Allow: ranges(32, "127.0.0.0/8"), AllowSet: true, Deny: ranges(32, "")})
		out = append(out, capRecord{ac: r.Addr, wantPeer: 200})
	}
	for i := 0; i < 100; i++ {
		r := build(sdk.ProxyRoute{Answer: &sdk.ProxyAnswer{Status: 302, Location: "https://example.org/" + strings.Repeat("t", 1900)},
			ResponseHeaders: &sdk.ProxyHeaders{Set: [][2]string{{fmt.Sprintf("X-Note-%d", i), sym(1500)}}}})
		out = append(out, capRecord{an: r.Ans, hd: r.Hdr, wantPeer: 302})
	}
	return out
}

func (c capRecord) headers() map[string]string {
	h := map[string]string{"X-Peer": "7F000001"}
	if c.ac != "" {
		h["X-Ac"] = c.ac
	}
	if c.an != "" {
		h["X-An"] = c.an
	}
	if c.hd != "" {
		h["X-Hd"] = c.hd
	}
	return h
}

// A table at the caps cannot exhaust the script's memory: the caches are
// bounded by bytes, so the memory does not depend on the table. Four rounds in
// other orders, every record each time: every status is the one the record
// says, none is a 503 and the log has no "out of memory". The peak is printed
// (-v) and held to half of tune.lua.maxmem.
func TestLuaMemoryAtTheCaps(t *testing.T) {
	recs := recordsAtTheCaps(t)
	maxmem := luaMaxMemMiB
	if v, err := strconv.Atoi(os.Getenv("PODOS_TEST_LUA_MAXMEM")); err == nil { // a probe by hand: the smallest memory that still holds
		maxmem = v
	}
	rig := startLuaRig(t, maxmem, podosLua)
	rnd := rand.New(rand.NewSource(1))
	peak, live := 0, 0
	for round := 0; round < 4; round++ {
		for _, i := range rnd.Perm(len(recs)) {
			c := recs[i]
			st, body := rig.ask("/x", c.headers())
			want := c.wantPeer
			switch {
			case st != want:
				t.Fatalf("round %d record %d: status %d, want %d (%q)", round, i, st, want, body)
			}
		}
		b, l := rig.mem()
		peak, live = max(peak, b), max(live, l)
		t.Logf("round %d: Lua memory %d KiB (%d KiB after a full collection)", round, b, l)
	}
	if strings.Contains(rig.stderr.String(), "out of memory") {
		t.Errorf("out of memory in the log:\n%.600s", rig.stderr.String())
	}
	if limit := maxmem * 1024; peak*2 > limit && maxmem == luaMaxMemMiB {
		t.Errorf("Lua memory reached %d KiB; tune.lua.maxmem is %d KiB and must stay twice as high as the peak", peak, limit)
	}
	t.Logf("caps: peak %d KiB, live %d KiB, tune.lua.maxmem %d KiB", peak, live, maxmem*1024)
}

// Fail closed. The same rig with a script that fails: the memory is too small
// for the script's first record (maxmem 1 with records of 24 KiB cannot run
// out, so the failure is made by a record that does not parse, a peer that is
// no address, a missing record and an address record in a table at the caps
// with the memory at its smallest). A refusal never turns into a pass.
func TestLuaFailsClosed(t *testing.T) {
	rig := startLuaRig(t, luaMaxMemMiB, podosLua)
	good := "1;7F000000/8;"
	deny := "0;;7F000000/8"
	peer := map[string]string{"X-Peer": "7F000001"}
	with := func(h map[string]string, kv ...string) map[string]string {
		out := map[string]string{}
		for k, v := range h {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	for _, c := range []struct {
		name string
		h    map[string]string
		want int
	}{
		{"allowed", with(peer, "X-Ac", good), 200},
		{"denied", with(peer, "X-Ac", deny), 403},
		{"IPv4-mapped peer", with(map[string]string{"X-Peer": "00000000000000000000FFFF7F000001"}, "X-Ac", deny), 403},
		{"garbage record", with(peer, "X-Ac", "nonsense"), 503},
		{"bad range", with(peer, "X-Ac", "0;;ZZ/8"), 503},
		{"range too long", with(peer, "X-Ac", "0;;7F000000/33"), 503},
		{"range of a wrong width", with(peer, "X-Ac", "0;;7F0000/8"), 503},
		{"no peer", map[string]string{"X-Ac": deny}, 503},
		{"peer is no address", with(map[string]string{"X-Peer": "xyz"}, "X-Ac", deny), 503},
		{"peer of 5 bytes", with(map[string]string{"X-Peer": "7F00000100"}, "X-Ac", deny), 503},
		{"answer record garbage", with(peer, "X-An", "nonsense"), 503},
		{"answer without a status", with(peer, "X-An", ";0;0;;;;"), 503},
		{"answer with a header record garbage", with(peer, "X-An", "410;0;0;Gone;;;", "X-Hd", "nonsense"), 503},
		{"answer with a bad header item", with(peer, "X-An", "410;0;0;Gone;;;", "X-Hd", ",;q"), 503},
		{"answer", with(peer, "X-An", "410;0;0;Gone;;;"), 410},
	} {
		if st, _ := rig.ask("/x", c.h); st != c.want {
			t.Errorf("%s: status %d, want %d", c.name, st, c.want)
		}
	}
}

// L. The matcher in Lua against pathrule, for random ranges and peers: odd
// prefix lengths, /0, the whole address, IPv6, an IPv4 peer mapped into IPv6.
// Each case is a record of one allow and one deny list and a peer; the answer
// (200 or 403) is pathrule.Allowed's.
func TestLuaRangesAgainstGo(t *testing.T) {
	rig := startLuaRig(t, luaMaxMemMiB, podosLua)
	rnd := rand.New(rand.NewSource(20260630))
	addr := func(v6 bool) netip.Addr {
		if v6 {
			var b [16]byte
			rnd.Read(b[:])
			return netip.AddrFrom16(b)
		}
		var b [4]byte
		rnd.Read(b[:])
		return netip.AddrFrom4(b)
	}
	// near returns an address that shares a random number of leading bits with a.
	near := func(a netip.Addr) netip.Addr {
		b := a.AsSlice()
		keep := rnd.Intn(len(b)*8 + 1)
		for i := keep; i < len(b)*8; i++ {
			if rnd.Intn(2) == 0 {
				b[i/8] ^= 0x80 >> (i % 8)
			}
		}
		out, _ := netip.AddrFromSlice(b)
		return out
	}
	list := func(peer netip.Addr) []string {
		var out []string
		for n := rnd.Intn(5); n > 0; n-- {
			var a netip.Addr
			switch rnd.Intn(4) {
			case 0:
				a = addr(rnd.Intn(2) == 0)
			default:
				a = near(peer) // a range that often holds the peer, or nearly
			}
			if rnd.Intn(8) == 0 && a.Is4() { // an IPv4 range written as mapped IPv6
				m := netip.AddrFrom16(a.As16())
				out = append(out, netip.PrefixFrom(m, 96+rnd.Intn(33)).String())
				continue
			}
			bits := rnd.Intn(a.BitLen() + 1)
			switch rnd.Intn(6) {
			case 0:
				bits = 0
			case 1:
				bits = a.BitLen()
			}
			out = append(out, netip.PrefixFrom(a, bits).String())
		}
		return out
	}
	agree, denied := 0, 0
	for i := 0; i < 3000; i++ {
		peer := addr(rnd.Intn(2) == 0)
		wire := peer // the form the socket gives: an IPv4 peer on a dual-stack listener is mapped
		if peer.Is4() && rnd.Intn(3) == 0 {
			wire = netip.AddrFrom16(peer.As16())
		}
		allow, deny := list(peer), list(peer)
		ap, err := pathrule.ParseRanges(allow)
		if err != nil {
			t.Fatalf("%v", err)
		}
		dp, err := pathrule.ParseRanges(deny)
		if err != nil {
			t.Fatalf("%v", err)
		}
		want := 200
		if !pathrule.Allowed(len(allow) > 0, ap, dp, pathrule.Peer(wire)) {
			want = 403
		}
		rec, field, err := addrRecord(sdk.ProxyRoute{Allow: allow, AllowSet: len(allow) > 0, Deny: deny})
		if err != nil {
			t.Fatalf("addrRecord(%s): %v", field, err)
		}
		hexPeer := fmt.Sprintf("%X", wire.AsSlice())
		if st, _ := rig.ask("/x", map[string]string{"X-Ac": rec, "X-Peer": hexPeer}); st != want {
			t.Fatalf("case %d: peer %s (%s), allow %v, deny %v: Lua answers %d, pathrule %d", i, wire, hexPeer, allow, deny, st, want)
		}
		agree++
		if want == 403 {
			denied++
		}
	}
	if denied < 300 || agree-denied < 300 {
		t.Errorf("the random cases are lopsided: %d denied of %d", denied, agree)
	}
	t.Logf("%d random cases agree with pathrule (%d denied)", agree, denied)
}

// The bound of the caches holds for the shapes that cost most per byte of text:
// many tiny records (a range is ten times its text in Lua), records of one
// item, records of sixteen. 4,000 distinct records of each kind are asked, far
// more than a cache holds; the memory after a full collection stays far below
// tune.lua.maxmem, and nothing answers 503.
func TestLuaCachesStayInTheirBound(t *testing.T) {
	rig := startLuaRig(t, luaMaxMemMiB, podosLua)
	rnd := rand.New(rand.NewSource(7))
	v4 := func(bits int) string {
		a := netip.AddrFrom4([4]byte{byte(11 + rnd.Intn(100)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))})
		return netip.PrefixFrom(a, bits).Masked().String()
	}
	kinds := []struct {
		name string
		rec  func(i int) map[string]string
	}{
		{"address, one range", func(i int) map[string]string {
			r, _, _ := addrRecord(sdk.ProxyRoute{Deny: []string{v4(32)}})
			return map[string]string{"X-Ac": r, "X-Peer": "01020304"}
		}},
		{"address, 32+32 IPv4 ranges", func(i int) map[string]string {
			var a, d []string
			for k := 0; k < 32; k++ {
				a, d = append(a, v4(9+rnd.Intn(24))), append(d, v4(9+rnd.Intn(24)))
			}
			r, _, _ := addrRecord(sdk.ProxyRoute{Allow: a, AllowSet: true, Deny: d})
			return map[string]string{"X-Ac": r, "X-Peer": "01020304"}
		}},
		{"headers, one item", func(i int) map[string]string {
			r, _ := headerRecord(&sdk.ProxyHeaders{Set: [][2]string{{"X-A", fmt.Sprint(rnd.Int())}}}, nil)
			return map[string]string{"X-An": "200;0;0;OK;;;", "X-Hd": r}
		}},
		{"headers, sixteen items", func(i int) map[string]string {
			h := &sdk.ProxyHeaders{}
			for k := 0; k < 16; k++ {
				h.Add = append(h.Add, [2]string{fmt.Sprintf("X-%d", k), fmt.Sprint(rnd.Int())})
			}
			r, _ := headerRecord(h, nil)
			return map[string]string{"X-An": "200;0;0;OK;;;", "X-Hd": r}
		}},
		{"answers", func(i int) map[string]string {
			return map[string]string{"X-An": fmt.Sprintf("302;0;0;Found;%%2Fn%d;;", rnd.Int())}
		}},
	}
	for _, k := range kinds {
		for i := 0; i < 4000; i++ {
			h := k.rec(i)
			if st, body := rig.ask("/x", h); st >= 500 {
				t.Fatalf("%s #%d: status %d %q", k.name, i, st, body)
			}
		}
		_, live := rig.mem()
		t.Logf("%-28s live %d KiB after 4,000 distinct records", k.name, live)
		if live > 1536 {
			t.Errorf("%s: %d KiB live; the three caches may hold 768 KiB of estimate and tune.lua.maxmem is %d KiB", k.name, live, luaMaxMemMiB*1024)
		}
	}
	if strings.Contains(rig.stderr.String(), "out of memory") {
		t.Errorf("out of memory in the log")
	}
}
