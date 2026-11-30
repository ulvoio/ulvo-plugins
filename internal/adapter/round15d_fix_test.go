package adapter

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// --- the Meter keeps the table before the last one for one more apply (item 2)

func countOf(t *testing.T, m *Meter, id string) (status [5]uint64, backends map[string][2]uint64) {
	t.Helper()
	cs, _, _ := m.Flush()
	for _, c := range cs {
		if c.ID == id {
			copy(status[:], c.Counters.Status)
			return status, c.Counters.Backends
		}
	}
	return status, nil
}

// A failed apply is followed by SetTable(old): nothing is lost, and a line of
// a route the new table lacks counts for that route while the old proxy still
// answers.
func TestMeterFailedApplyLosesNothing(t *testing.T) {
	m := NewMeter(nil, nil)
	old := tableOf(route1("r-1", "a:1"), route1("r-2", "b:1"))
	m.SetTable(old)
	for i := 0; i < 100; i++ {
		m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
		m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "b:1"})
	}
	m.Flush()
	m.SetTable(tableOf(route1("r-1", "a:2"))) // the apply begins
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "b:1"})
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"}) // the old config still serves
	m.SetTable(old)                                           // the apply failed
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "b:1"})
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
	cs, px, _ := m.Flush()
	if len(cs) != 2 {
		t.Fatalf("%d counter lines, want 2", len(cs))
	}
	for _, c := range cs {
		if c.Counters.Status[1] != 102 {
			t.Errorf("%s: %d requests, want 102", c.ID, c.Counters.Status[1])
		}
	}
	if cs[0].Counters.Backends["a:1"][0] != 102 || cs[1].Counters.Backends["b:1"][0] != 102 {
		t.Errorf("backends %v %v", cs[0].Counters.Backends, cs[1].Counters.Backends)
	}
	if px.Proxy.Unrouted[1] != 0 || px.Proxy.LinesRead != 204+0 {
		t.Errorf("unrouted %v, lines read %d", px.Proxy.Unrouted, px.Proxy.LinesRead)
	}
}

// A route that goes and comes back within one apply keeps its totals, and a
// route in two tables keeps its totals.
func TestMeterReturningRouteKeepsTotals(t *testing.T) {
	m := NewMeter(nil, nil)
	m.SetTable(tableOf(route1("r-1", "a:1", "b:1"), route1("r-2", "c:1")))
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "c:1"})
	m.SetTable(tableOf(route1("r-1", "a:1", "d:1"))) // r-2 goes, b:1 goes
	m.SetTable(tableOf(route1("r-1", "a:1", "d:1"), route1("r-2", "c:1")))
	m.Resend() // every route is sent, dirty or not
	st, be := countOf(t, m, "r-2")
	if st[1] != 1 || be["c:1"][0] != 1 {
		t.Errorf("r-2 returned: %v %v, want its total of 1", st, be)
	}
	m.Resend()
	st, be = countOf(t, m, "r-1")
	if st[1] != 1 || be["a:1"][0] != 1 {
		t.Errorf("r-1 in both tables: %v %v", st, be)
	}
}

// Memory is bounded at two tables: what is in neither of the last two is gone.
func TestMeterPrunesAfterOneMoreApply(t *testing.T) {
	m := NewMeter(nil, nil)
	m.SetTable(tableOf(route1("r-1", "a:1", "b:1"), route1("r-2", "c:1")))
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "b:1"})
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "c:1"})
	m.SetTable(tableOf(route1("r-1", "a:1")))
	if m.state("r-2") == nil || m.state("r-1").backend("b:1") == nil {
		t.Fatal("the table before the last is kept for one more apply")
	}
	if _, ok := m.routes["r-2"]; ok {
		t.Fatal("r-2 is not in the table in force")
	}
	// the totals of r-2 are still sent while dirty
	cs, _, _ := m.Flush()
	if len(cs) != 2 {
		t.Fatalf("%d counter lines, want 2 (r-2 stays until the next apply)", len(cs))
	}
	m.SetTable(tableOf(route1("r-1", "a:1")))
	if m.state("r-2") != nil || m.state("r-1").backend("b:1") != nil || len(m.prev) != 0 {
		t.Fatal("what is in neither of the last two tables is dropped")
	}
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "c:1"})
	_, px, _ := m.Flush()
	if px.Proxy.Unrouted[1] != 1 {
		t.Errorf("unrouted %v: r-2 is unknown now", px.Proxy.Unrouted)
	}
}

// --- a counter line never passes 16 KiB (item 8)

func TestCounterLineMeasuredAtTheEdge(t *testing.T) {
	// IPv6 addresses and counts of 20 digits: the old estimate (50 bytes a
	// backend) was far too small for them.
	const big = ^uint64(0) >> 1
	build := func(n int) sdk.ProxyLine {
		m := NewMeter(nil, nil)
		var addrs []string
		for i := 0; i < n; i++ {
			addrs = append(addrs, "[2001:db8:85a3:0:0:8a2e:370:"+strconv.Itoa(i)+"]:8080")
		}
		m.SetTable(tableOf(route1("r-1", addrs...)))
		for _, a := range addrs {
			rs := m.routes["r-1"]
			rs.backends[a][0], rs.backends[a][1] = big, big
		}
		m.routes["r-1"].dirty = true
		cs, _, _ := m.Flush()
		return cs[0]
	}
	lastKept, firstDropped := 0, 0
	for n := 1; n < 400 && firstDropped == 0; n++ {
		l := build(n)
		b, _ := json.Marshal(l)
		if len(b)+1 > sdk.MaxCounterLineBytes {
			t.Fatalf("%d backends: a line of %d bytes", n, len(b))
		}
		if l.Counters.Backends != nil {
			lastKept = n
		} else {
			firstDropped = n
		}
	}
	if lastKept == 0 || firstDropped != lastKept+1 {
		t.Fatalf("last kept %d, first dropped %d: the edge must be where the line really passes the limit", lastKept, firstDropped)
	}
	// at the edge the line is long, not short: backends are not dropped early
	b, _ := json.Marshal(build(lastKept))
	if len(b)+1 > sdk.MaxCounterLineBytes || len(b)+1 < sdk.MaxCounterLineBytes-200 {
		t.Errorf("the last kept line has %d bytes, want just under %d", len(b)+1, sdk.MaxCounterLineBytes)
	}
}

// --- the order of a flush (item 4)

// fakeCore records the calls of a flush: the lines of each, and fails the
// calls whose number is in fail.
type fakeCore struct {
	mu    sync.Mutex
	calls [][]sdk.ProxyLine
	fail  map[int]bool
	n     int
}

func newFakeCore(t *testing.T) (*fakeCore, *sdk.Client) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, sdk.CoreSocket))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCore{fail: map[int]bool{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.n++
		var lines []sdk.ProxyLine
		sc := bufio.NewScanner(r.Body)
		sc.Buffer(nil, sdk.MaxRequestsBytes)
		for sc.Scan() {
			var l sdk.ProxyLine
			if json.Unmarshal(sc.Bytes(), &l) == nil {
				lines = append(lines, l)
			}
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if f.fail[f.n] {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid","message":"x"}}`))
			return
		}
		f.calls = append(f.calls, lines)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, sdk.ClientFor(dir)
}

func manyRoutesReporter(t *testing.T, n int) (*Reporter, *fakeCore) {
	t.Helper()
	f, cli := newFakeCore(t)
	r := NewReporter(testReporter().log, func() map[string]int { return nil }, func() *sdk.Client { return cli })
	var rs []sdk.ProxyRoute
	for i := 0; i < n; i++ {
		rs = append(rs, route1("r-"+strconv.Itoa(1000+i)))
	}
	r.Meter().SetTable(tableOf(rs...))
	for _, x := range rs {
		r.Meter().Observe(Prefix{ID: x.ID, Status: 200})
	}
	return r, f
}

func counterIDs(lines []sdk.ProxyLine) map[string]bool {
	ids := map[string]bool{}
	for _, l := range lines {
		if l.Counters != nil {
			ids[l.ID] = true
		}
	}
	return ids
}

// More than 500 dirty routes: the proxy line is the first line of the first
// call, and every counter line arrives.
func TestFlushProxyLineFirstWithManyRoutes(t *testing.T) {
	r, f := manyRoutesReporter(t, 700)
	r.flush()
	if len(f.calls) != 2 || len(f.calls[0]) != batchLines || len(f.calls[1]) != 701-batchLines {
		t.Fatalf("calls of %d lines", len(f.calls))
	}
	if f.calls[0][0].Proxy == nil {
		t.Fatalf("the first line of the first call is %+v, want the proxy line", f.calls[0][0])
	}
	for i, c := range f.calls {
		for j, l := range c {
			if l.Proxy != nil && (i != 0 || j != 0) {
				t.Errorf("the proxy line is at call %d, line %d", i, j)
			}
		}
	}
	ids := counterIDs(append(append([]sdk.ProxyLine{}, f.calls[0]...), f.calls[1]...))
	if len(ids) != 700 {
		t.Errorf("%d counter lines arrived, want 700", len(ids))
	}
}

// A call that fails in the middle of a flush: the next flush sends every
// total again, the proxy line first.
func TestFlushFailedBatchThenResend(t *testing.T) {
	for _, failing := range []int{1, 2} {
		r, f := manyRoutesReporter(t, 700)
		f.fail[failing] = true
		r.flush() // the call number `failing` fails
		f.mu.Lock()
		before := len(f.calls)
		f.mu.Unlock()
		// a failed call ends the flush (S4): the calls after it are not tried
		if before != failing-1 {
			t.Fatalf("fail %d: %d calls arrived, want %d", failing, before, failing-1)
		}
		r.flush() // nothing changed, but Resend marked everything
		f.mu.Lock()
		resent := f.calls[before:]
		f.mu.Unlock()
		var all []sdk.ProxyLine
		for _, c := range resent {
			all = append(all, c...)
		}
		if len(all) != 701 || all[0].Proxy == nil || len(counterIDs(all)) != 700 {
			t.Fatalf("fail %d: resent %d lines, first %+v, %d counter lines; want all 700 and the proxy line first", failing, len(all), all[0], len(counterIDs(all)))
		}
		// the totals are the cumulative ones
		for _, l := range all {
			if l.Counters != nil && l.Counters.Status[1] != 1 {
				t.Fatalf("fail %d: route %s has %d", failing, l.ID, l.Counters.Status[1])
			}
		}
	}
}

// --- the prefix scanner and the line rules (items 5, 6, 7)

func TestAddStatusZeroOrUnreadableIsA499(t *testing.T) {
	r := testReporter()
	for _, s := range []string{"0", "-3", `"x"`, "NaN"} {
		r.add([]byte(`{"id":"r-1","s":` + s + `,"d":0.1,"i":1,"o":0,"b":"s1","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`))
	}
	rs := r.meter.routes["r-1"]
	if rs.status[3] != 4 || rs.status[4] != 0 {
		t.Fatalf("status counts %v, want four 4xx (499) and no 5xx", rs.status)
	}
	// all four are sent as 499 (round 15e, S24: every counted request leaves a
	// line, also one whose status the old whole-object parse could not read)
	if len(r.pend) != 4 || r.pend[0].Status != 499 || r.pend[3].Status != 499 {
		t.Fatalf("pending %+v", r.pend)
	}
}

func TestAdd400IsA499OnlyForCRAndCH(t *testing.T) {
	r := testReporter()
	line := func(f string) []byte {
		return []byte(`{"id":"r-1","s":400,"d":0.1,"i":1,"o":0,"f":"` + f + `","b":"s1","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`)
	}
	r.add(line("CR--"))
	r.add(line("CH--")) // the client left while the backend worked
	r.add(line("CD--")) // a backend's own 400, the client left later
	r.add(line("PR--"))
	r.add(line("--"))
	want := []int{499, 499, 400, 400, 400}
	if len(r.pend) != len(want) {
		t.Fatalf("pending %+v", r.pend)
	}
	for i, w := range want {
		if r.pend[i].Status != w {
			t.Fatalf("line %d: status %d, want %d (%+v)", i, r.pend[i].Status, w, r.pend)
		}
	}
}

// nginx logs 400 with an empty id for a client that left in the middle of its
// head: one unrouted 4xx, no route's.
func TestAddEmptyIDWith400IsOneUnrouted4xx(t *testing.T) {
	r := testReporter()
	r.add([]byte(`{"id":"","s":400,"d":0.1,"i":10,"o":0,"f":"","b":"","t":1.5,"m":"-","h":"-","p":"-","c":"1.2.3.4","r":""}`))
	if r.meter.LinesRead() != 1 || r.meter.unrouted[3] != 1 || sumU(r.meter.unrouted) != 1 || len(r.pend) != 0 {
		t.Fatalf("lines %d unrouted %v pending %d, want one unrouted 4xx", r.meter.LinesRead(), r.meter.unrouted, len(r.pend))
	}
}

func sumU(v [5]uint64) (n uint64) {
	for _, x := range v {
		n += x
	}
	return
}

func TestScanPrefixFirstKeyWins(t *testing.T) {
	s, ok := scanPrefix([]byte(`{"id":"r-1","s":200,"d":0.1,"i":1,"o":2,"f":"CR","b":"s1","h":"x","s":503,"id":"r-2","b":"evil","f":"--"}`))
	if !ok || s.p.Status != 200 || s.p.ID != "r-1" || s.p.Backend != "s1" || string(s.term) != "CR" || !s.complete {
		t.Fatalf("%+v ok=%v", s, ok)
	}
	// a key stood in an escaped string of the URL is not a key
	s, ok = scanPrefix([]byte(`{"id":"r-1","s":200,"d":1,"i":1,"o":1,"b":"s1","h":"x\",\"s\":500,\"q\":\"","s":503}`))
	if !ok || s.p.Status != 200 {
		t.Fatalf("%+v ok=%v", s, ok)
	}
}

func TestScanPrefixShortObjectNeedsIDAndStatus(t *testing.T) {
	for in, want := range map[string]bool{
		`{}`:                   false,
		`{"id":"r-1"}`:         false,
		`{"s":200}`:            false,
		`{"id":"","s":404}`:    true,
		`{"id":"r-1","s":200}`: true,
	} {
		if _, ok := scanPrefix([]byte(in)); ok != want {
			t.Errorf("%s: ok = %v, want %v", in, ok, want)
		}
	}
}

// A request line goes through an unreadable-prefix path of add: a short object
// without a status is dropped, not counted as a 499.
func TestAddShortObjectWithoutStatusIsNotCounted(t *testing.T) {
	r := testReporter()
	r.add([]byte(`{"id":"r-1"}`))
	r.add([]byte(`{}`))
	if r.meter.LinesRead() != 0 || r.drop != 2 {
		t.Fatalf("lines read %d, dropped %d", r.meter.LinesRead(), r.drop)
	}
}

// FuzzScanPrefix: no input panics, and a result that is ok never reads past
// what it has.
func FuzzScanPrefix(f *testing.F) {
	for _, s := range []string{
		`{}`, `{`, `{"`, `{"\`, `{"id":"r-1","s":`, `{"id":"r-1","s":200,"d":1e999,"i":-5,"o":99999999999999999999,"b":"s1"`,
		`{"id":"r-1","s":NaN,"d":NaN,"i":1,"o":1,"b":"s1"}`, `{"id":"r-1","s":000,"d":0.0,"i":1,"o":1,"b":"s1","t":1}`,
		`{"id":"r-1","s":200,"d":0x1p-2,"i":1,"o":1,"b":"s1","h":"x\",\"s\":500,\"q\":\"","s":503}`,
		`{"id":"r-1","s":2e2,"d":-1.0e-3,"i":1,"o":1,"f":"CD","b":"s1"}`,
		`{"id":"r-1","s":400,"d":1,"i":1,"o":1,"f":"CR","b":"s1"}`,
		`{"id":"r-1","s":200,"d":1,"i":1,"o":1,"b":"s1","p":"` + strings.Repeat(`\`, 4000),
		`{"id":{"a":1}}`, `{"id":"r-1" "s":1}`, `{:}`, `{"a"`, `{"a":`, `{"a": `, `{,,,}`,
		`{"id":"r-1","s":200,"d":0.012,"i":400,"o":5000,"f":"----","z":"1","b":"[2001:db8::1]:80, 10.0.0.1:80 : s2","t":1.5}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || b[0] != '{' {
			return
		}
		s, ok := scanPrefix(b)
		if s.p.Duration < 0 || s.p.Duration > 24*time.Hour {
			t.Fatalf("duration %v", s.p.Duration)
		}
		if ok && s.complete && !strings.Contains(string(b), "}") {
			t.Fatalf("complete without a brace: %q", b)
		}
		// the Reporter's rule on top of it never panics either
		r := &Reporter{log: testReporter().log, meter: NewMeter(nil, nil), soon: make(chan struct{}, 1), full: make(chan struct{}, 1)}
		r.add(b)
	})
}
