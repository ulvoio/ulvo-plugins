package main

import (
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

func TestLogFormatPrefixOrder(t *testing.T) {
	// f (the termination state) comes before b: a cut line counts from the
	// prefix, and the 499 rule needs f.
	keys := []string{`"id":`, `"s":`, `"d":`, `"i":`, `"o":`, `"f":`, `"z":`, `"b":`, `"t":`, `"m":`, `"h":`, `"p":`, `"c":`, `"r":`, `"u":`, `"ua":`, `"rf":`}
	last := -1
	for _, k := range keys {
		i := strings.Index(logFormat, k)
		if i < 0 {
			t.Fatalf("the log format has no %s", k)
		}
		if i < last {
			t.Errorf("%s is out of the prefix order (id s d i o b, then the rest)", k)
		}
		last = i
	}
	for _, want := range []string{"%Ta.0e-3", "%U", "%B", "%si:%sp"} {
		if !strings.Contains(logFormat, want) {
			t.Errorf("the log format lacks %s", want)
		}
	}
}

// oneShot is a PacketConn that returns its datagrams once and then fails.
type oneShot struct {
	net.PacketConn
	dgrams [][]byte
}

func (o *oneShot) ReadFrom(b []byte) (int, net.Addr, error) {
	if len(o.dgrams) == 0 {
		return 0, nil, io.EOF
	}
	n := copy(b, o.dgrams[0])
	o.dgrams = o.dgrams[1:]
	return n, nil, nil
}

// realLine fills the real log format with values the way HAProxy does.
func realLine(status, term, server string) string {
	return strings.NewReplacer(
		"%[var(txn.id),json]", "r-1", "%ST", status, "%Ta", "250", "%U", "120", "%B", "4096", "%ts", term,
		"%si:%sp", server, "%Ts.%ms", "1.5", "%[var(txn.method),json]", "GET", "%[var(txn.host),json]", "a.example",
		"%[capture.req.hdr(2),json(utf8s)]", "/x", "%[var(txn.client),json]", "1.2.3.4", "%[var(txn.rid),json]", "rid",
		"%Tr", "12", "%[capture.req.hdr(0),json(utf8s)]", "curl", "%[capture.req.hdr(1),json(utf8s)]", "https://a.example",
		"%[var(txn.z),json]", "1").Replace(logFormat)
}

// The line the real format produces goes through the shared prefix scanner:
// whole, cut in the path (the prefix is whole) and cut inside the prefix.
func TestRealFormatThroughThePrefixScanner(t *testing.T) {
	rep := adapter.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
	rep.Meter().SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1", Backends: []sdk.ProxyBackend{{Addr: "10.0.0.2:80"}}}}})
	whole := realLine("200", "----", "10.0.0.2:80")
	noServer := realLine("503", "SC--", "-:-")
	gone := realLine("400", "CH--", "10.0.0.2:80") // the client left: 499
	cutPath := whole[:strings.Index(whole, `"p":"/x`)+len(`"p":"/`)]
	cutInPrefix := whole[:strings.Index(whole, `"b":`)+len(`"b":"10.0`)]
	cutAfterF := gone[:strings.Index(gone, `"b":`)+len(`"b":"10.0.0.2:80"`)]
	rep.Read(&oneShot{dgrams: [][]byte{[]byte(whole), []byte(noServer), []byte(cutPath), []byte(cutInPrefix), []byte(gone), []byte(cutAfterF)}})
	cs, _, _ := rep.Meter().Flush()
	if len(cs) != 1 || cs[0].Counters == nil {
		t.Fatalf("counter lines %+v", cs)
	}
	c := cs[0].Counters
	// 200, 200 (cut in the path), 503 without a server, 499 twice; the line cut in the prefix is not counted
	if c.Status[1] != 2 || c.Status[4] != 1 || c.Status[3] != 2 || rep.Meter().LinesRead() != 5 {
		t.Errorf("status %v, lines read %d", c.Status, rep.Meter().LinesRead())
	}
	if c.ByProxy != 1 || c.Backends["10.0.0.2:80"][0] != 4 {
		t.Errorf("by proxy %d, backends %v: -:- is no backend", c.ByProxy, c.Backends)
	}
	if c.BytesIn != 5*120 || c.BytesOut != 5*4096 {
		t.Errorf("bytes %d in, %d out", c.BytesIn, c.BytesOut)
	}
}

func TestUnroutedRequestsAreLogged(t *testing.T) {
	cfg := mustParse(t, testTable()).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).cfg()
	if strings.Contains(cfg, "set-log-level silent") {
		t.Error("a request no route took must be logged (empty id), not silenced")
	}
	if n := strings.Count(cfg, "log-steps close"); n != 2 {
		t.Errorf("both frontends must log at close, got %d", n)
	}
}

// Only a routed request has an early line. HAProxy prints "-" for the unset
// txn.id (and nothing for an empty one): an aborted request no route took has
// status -1, an unset z and id "-", and is a request line, counted once as
// unrouted.
func TestEarlyLineNeedsAnID(t *testing.T) {
	line := func(id string) string {
		return `{"id":"` + id + `","s":-1,"d":0.0e-3,"i":0,"o":0,"f":"CR--","z":"-","b":"-:-","t":1.5}`
	}
	if !isEarly([]byte(line("r-1"))) {
		t.Error("a routed early line is early")
	}
	for _, id := range []string{"-", ""} {
		if isEarly([]byte(line(id))) {
			t.Errorf("id %q: an aborted request no route took is a request line, not an early one", id)
		}
	}
	rep := adapter.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
	rep.Meter().SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1"}}})
	woken := 0
	rep.Read(startFilter{PacketConn: &oneShot{dgrams: [][]byte{[]byte(line("-"))}}, wake: func() { woken++ }})
	if woken != 0 || rep.Meter().LinesRead() != 1 {
		t.Errorf("woken %d, lines read %d: the unrouted close line must be counted once", woken, rep.Meter().LinesRead())
	}
}

// HAProxy cuts a log line at 4096 bytes: with a long path the early line
// loses its end, but z stands in the prefix, so it is still told and dropped,
// and the request counts once, from its close line.
func TestCutEarlyLineIsDropped(t *testing.T) {
	long := "/" + strings.Repeat("a", 5000)
	mk := func(status, z string) []byte {
		l := strings.NewReplacer(
			"%[var(txn.id),json]", "r-1", "%ST", status, "%Ta", "0", "%U", "120", "%B", "0", "%ts", "--",
			"%si:%sp", "-:-", "%Ts.%ms", "1.5", "%[var(txn.method),json]", "GET", "%[var(txn.host),json]", "a.example",
			"%[capture.req.hdr(2),json(utf8s)]", long, "%[var(txn.client),json]", "1.2.3.4", "%[var(txn.rid),json]", "rid",
			"%Tr", "-1", "%[capture.req.hdr(0),json(utf8s)]", "curl", "%[capture.req.hdr(1),json(utf8s)]", "-",
			"%[var(txn.z),json]", z).Replace(logFormat)
		return []byte(l[:4096])
	}
	early, closeLine := mk("-1", "-"), mk("200", "1")
	if !isEarly(early) || isEarly(closeLine) {
		t.Fatalf("isEarly: early %v, close %v", isEarly(early), isEarly(closeLine))
	}
	rep := adapter.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
	rep.Meter().SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1", Backends: []sdk.ProxyBackend{{Addr: "10.0.0.2:80"}}}}})
	woken := 0
	rep.Read(startFilter{PacketConn: &oneShot{dgrams: [][]byte{early, closeLine}}, wake: func() { woken++ }})
	cs, _, _ := rep.Meter().Flush()
	if woken != 1 || rep.Meter().LinesRead() != 1 || len(cs) != 1 || cs[0].Counters.Status[1] != 1 || cs[0].Counters.Status[3] != 0 {
		t.Errorf("woken %d, lines read %d, counters %+v: one request, not counted twice", woken, rep.Meter().LinesRead(), cs)
	}
}

func TestParseInfo(t *testing.T) {
	in, err := parseInfo("Name: HAProxy\nVersion: 3.4.8\nPid: 42\nCumConns: 7\nCumReq: 9\nDroppedLogs: 3\nCurrConns: 1\n")
	if err != nil || in != (info{Pid: 42, CumReq: 9, CumConns: 7, DroppedLogs: 3}) {
		t.Fatalf("got %+v, %v", in, err)
	}
	if _, err := parseInfo("Name: HAProxy\n"); err == nil {
		t.Error("no Pid must be an error")
	}
	in, err = parseInfo("Pid: 5\nCumReq: x\n")
	if err != nil || in.CumReq != 0 || in.Pid != 5 {
		t.Errorf("a bad counter stays zero: %+v, %v", in, err)
	}
}

// fakeInfo serves `show info` replies from a list, one per connection.
func fakeInfo(t *testing.T, replies *[]string) rtClient {
	t.Helper()
	dir, err := os.MkdirTemp("", "hap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
			if len(*replies) > 0 {
				_, _ = c.Write([]byte((*replies)[0]))
				if len(*replies) > 1 {
					*replies = (*replies)[1:]
				}
			}
			c.Close()
		}
	}()
	return rtClient{sock: sock}
}

func TestOwnCountersAreMonotonicAcrossReloads(t *testing.T) {
	replies := []string{
		"Pid: 10\nCumReq: 100\nCumConns: 40\nDroppedLogs: 1\n",
		"Pid: 10\nCumReq: 150\nCumConns: 60\nDroppedLogs: 2\n",
		"Pid: 11\nCumReq: 5\nCumConns: 2\nDroppedLogs: 0\n", // after a reload: counts from zero
		"Pid: 11\nCumReq: 20\nCumConns: 9\nDroppedLogs: 4\n",
	}
	o := &ownCounters{rc: fakeInfo(t, &replies)}
	want := [][3]uint64{{100, 40, 1}, {150, 60, 2}, {155, 62, 2}, {170, 69, 6}}
	for i, w := range want {
		got := o.read()
		if got.ProxyRequests != w[0] || got.ConnectionsAccepted != w[1] || got.LinesLost != w[2] {
			t.Fatalf("read %d: got %+v, want %v", i, got, w)
		}
	}
}

func TestOwnCountersFoldBeforeReload(t *testing.T) {
	replies := []string{
		"Pid: 10\nCumReq: 100\nCumConns: 40\nDroppedLogs: 0\n", // the fold, just before the new process
		"Pid: 11\nCumReq: 3\nCumConns: 1\nDroppedLogs: 0\n",
	}
	o := &ownCounters{rc: fakeInfo(t, &replies)}
	o.fold()
	if got := o.read(); got.ProxyRequests != 103 || got.ConnectionsAccepted != 41 {
		t.Errorf("got %+v, want 103 and 41", got)
	}
}

func TestOwnCountersKeepTotalsWhenTheSocketFails(t *testing.T) {
	replies := []string{"Pid: 10\nCumReq: 100\nCumConns: 40\nDroppedLogs: 1\n"}
	rc := fakeInfo(t, &replies)
	o := &ownCounters{rc: rc}
	o.read()
	o.rc = rtClient{sock: filepath.Join(t.TempDir(), "gone")}
	if got := o.read(); got.ProxyRequests != 100 || got.LinesLost != 1 {
		t.Errorf("a failed read must keep the last totals, got %+v", got)
	}
}

// The adapter's own stats-socket commands are in CumReq (measured): they are
// subtracted, across a reload too.
func TestOwnCountersSubtractTheAdaptersCommands(t *testing.T) {
	// CumReq as HAProxy counts it: traffic plus every command sent to it.
	replies := []string{
		"Pid: 10\nCumReq: 51\nCumConns: 1\nDroppedLogs: 0\n", // 50 requests and this command
		"Pid: 10\nCumReq: 53\nCumConns: 1\nDroppedLogs: 0\n", // one `show stat` and this command in between: 0 new requests
		"Pid: 10\nCumReq: 64\nCumConns: 1\nDroppedLogs: 0\n", // the fold: 10 more requests and this command
		"Pid: 11\nCumReq: 2\nCumConns: 1\nDroppedLogs: 0\n",  // the new process: 1 request and this command
	}
	rc := fakeInfo(t, &replies)
	rc.calls = new(atomic.Uint64)
	o := &ownCounters{rc: rc}
	if got := o.read(); got.ProxyRequests != 50 {
		t.Fatalf("first read: got %d, want 50", got.ProxyRequests)
	}
	rc.calls.Add(1) // a `show stat`
	if got := o.read(); got.ProxyRequests != 50 {
		t.Fatalf("second read: got %d, want 50", got.ProxyRequests)
	}
	o.fold()
	if got := o.read(); got.ProxyRequests != 61 {
		t.Fatalf("after the reload: got %d, want 61", got.ProxyRequests)
	}
}

func TestRtClientCountsItsCommands(t *testing.T) {
	replies := []string{"Pid: 1\n"}
	rc := fakeInfo(t, &replies)
	rc.calls = new(atomic.Uint64)
	if _, err := rc.info(); err != nil {
		t.Fatal(err)
	}
	_ = rc.inflight()
	if n := rc.callCount(); n != 2 {
		t.Errorf("counted %d commands, want 2", n)
	}
	gone := rtClient{sock: filepath.Join(t.TempDir(), "gone"), calls: new(atomic.Uint64)}
	_ = gone.inflight()
	if n := gone.callCount(); n != 0 {
		t.Errorf("a command that was never sent was counted: %d", n)
	}
}
