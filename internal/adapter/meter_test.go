package adapter

import (
	"encoding/json"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

func tableOf(routes ...sdk.ProxyRoute) sdk.ProxyTable { return sdk.ProxyTable{Routes: routes} }

func route1(id string, addrs ...string) sdk.ProxyRoute {
	r := sdk.ProxyRoute{ID: id}
	for _, a := range addrs {
		r.Backends = append(r.Backends, sdk.ProxyBackend{Addr: a, Weight: 1})
	}
	return r
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestMeter(own func() Own) (*Meter, *clock) {
	c := &clock{t: time.Unix(5000, 0)}
	return NewMeter(own, c.now), c
}

func TestMeterCountsClassesBucketsBytesBackends(t *testing.T) {
	m, _ := newTestMeter(nil)
	m.SetTable(tableOf(route1("r-1", "a:1", "b:1")))
	obs := func(status int, d time.Duration, backend string) {
		m.Observe(Prefix{ID: "r-1", Status: status, Duration: d, BytesIn: 10, BytesOut: 100, Backend: backend})
	}
	obs(200, 500*time.Microsecond, "a:1")
	obs(404, time.Millisecond, "b:1") // on the bound: first bucket
	obs(500, 1500*time.Millisecond, "b:1")
	obs(503, 2*time.Minute, "") // above every bound; answered by the proxy
	obs(301, 3*time.Millisecond, "gone:1")
	obs(200, 59*time.Second, "a:1")
	cs, px, ok := m.Flush()
	if len(cs) != 1 || !ok {
		t.Fatalf("lines %d ok %v", len(cs), ok)
	}
	c := cs[0].Counters
	wantStatus := []uint64{0, 2, 1, 1, 2}
	for i, v := range wantStatus {
		if c.Status[i] != v {
			t.Fatalf("status %v, want %v", c.Status, wantStatus)
		}
	}
	wantLat := map[int]uint64{0: 2, 2: 1, 10: 1, 14: 1, 15: 1}
	for i, v := range c.Latency {
		if v != wantLat[i] {
			t.Fatalf("latency %v, want %v", c.Latency, wantLat)
		}
	}
	if len(c.Status) != sdk.StatusClasses || len(c.Latency) != sdk.LatencyBuckets {
		t.Fatalf("lengths %d %d", len(c.Status), len(c.Latency))
	}
	if c.BytesIn != 60 || c.BytesOut != 600 || c.ByProxy != 1 {
		t.Fatalf("bytes %d %d by_proxy %d", c.BytesIn, c.BytesOut, c.ByProxy)
	}
	if c.Backends["a:1"] != [2]uint64{2, 0} || c.Backends["b:1"] != [2]uint64{2, 1} || len(c.Backends) != 2 {
		t.Fatalf("backends %v: a replica not in the table must not appear", c.Backends)
	}
	if px.Proxy.LinesRead != 6 || len(px.Proxy.Epoch) < 1 || len(px.Proxy.Epoch) > sdk.MaxEpochLen {
		t.Fatalf("proxy %+v", px.Proxy)
	}
	for _, ch := range px.Proxy.Epoch {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') {
			t.Fatalf("epoch %q", px.Proxy.Epoch)
		}
	}
	if _, err := json.Marshal(cs[0]); err != nil {
		t.Fatal(err)
	}
}

func TestMeterUnroutedAndUnknownIDs(t *testing.T) {
	m, _ := newTestMeter(nil)
	m.SetTable(tableOf(route1("r-1")))
	if m.Observe(Prefix{ID: "", Status: 404, BytesIn: 5, BytesOut: 7}) || m.Observe(Prefix{ID: "r-evil", Status: 502, BytesIn: 1, BytesOut: 2}) {
		t.Fatal("a line with no route must not be sent")
	}
	if len(m.routes) != 1 {
		t.Fatalf("a line's id became a key: %d routes", len(m.routes))
	}
	cs, px, ok := m.Flush()
	p := px.Proxy
	if len(cs) != 0 || !ok || p.Unrouted[3] != 1 || p.Unrouted[4] != 1 || p.UnroutedBytes[0] != 6 || p.UnroutedBytes[1] != 9 || p.LinesRead != 2 {
		t.Fatalf("counters %v proxy %+v", cs, p)
	}
}

func TestMeterSetTablePrunes(t *testing.T) {
	m, _ := newTestMeter(nil)
	m.SetTable(tableOf(route1("r-1", "a:1", "b:1"), route1("r-2", "c:1")))
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "b:1"})
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "c:1"})
	m.SetTable(tableOf(route1("r-1", "a:1", "d:1")))
	if _, ok := m.routes["r-2"]; ok {
		t.Fatal("r-2 is in the table in force")
	}
	if _, ok := m.routes["r-1"].backends["b:1"]; ok || m.routes["r-1"].backends["a:1"][0] != 1 {
		t.Fatalf("backends %v", m.routes["r-1"].backends)
	}
	// one more apply: both are dropped (TestMeterPrunesAfterOneMoreApply)
	m.SetTable(tableOf(route1("r-1", "a:1", "d:1")))
	m.Observe(Prefix{ID: "r-2", Status: 200, Backend: "c:1"}) // now unrouted
	cs, px, _ := m.Flush()
	if len(cs) != 1 || cs[0].ID != "r-1" || px.Proxy.Unrouted[1] != 1 {
		t.Fatalf("%v %+v", cs, px.Proxy)
	}
}

func TestMeterLineBucket(t *testing.T) {
	m, c := newTestMeter(nil)
	m.SetTable(tableOf(route1("r-1", "a:1"), route1("r-2", "b:1")))
	sent := func(id string, n int) (k int) {
		for i := 0; i < n; i++ {
			if m.Observe(Prefix{ID: id, Status: 200, Backend: "a:1"}) {
				k++
			}
		}
		return
	}
	if k := sent("r-1", 900); k != sdk.LineBurst {
		t.Fatalf("burst: sent %d, want %d", k, sdk.LineBurst)
	}
	if k := sent("r-2", 5); k != 5 {
		t.Fatalf("another route has its own bucket: sent %d", k)
	}
	c.t = c.t.Add(time.Second)
	if k := sent("r-1", 900); k != sdk.LineRate {
		t.Fatalf("after one second: sent %d, want %d", k, sdk.LineRate)
	}
	c.t = c.t.Add(time.Hour)
	if k := sent("r-1", 900); k != sdk.LineBurst {
		t.Fatalf("refill is capped at the burst: sent %d", k)
	}
	cs, _, _ := m.Flush()
	if cs[0].Counters.LinesSkipped != 500+700+500 {
		t.Fatalf("lines_skipped %d", cs[0].Counters.LinesSkipped)
	}
	var total uint64
	for _, v := range cs[0].Counters.Status {
		total += v
	}
	if total != 2700 {
		t.Fatalf("counted %d of 2700: every line counts, sent or not", total)
	}
}

func TestMeterFlushAtRestAndBusy(t *testing.T) {
	own := Own{}
	m, _ := newTestMeter(func() Own { return own })
	m.SetTable(tableOf(route1("r-1", "a:1")))
	if cs, _, ok := m.Flush(); len(cs) != 0 || ok || m.Busy() {
		t.Fatal("nothing counted: nothing sent, not busy")
	}
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
	if cs, _, ok := m.Flush(); len(cs) != 1 || !ok || !m.Busy() {
		t.Fatal("traffic: one counter line, a proxy line, busy")
	}
	if cs, _, ok := m.Flush(); len(cs) != 0 || ok || m.Busy() {
		t.Fatal("at rest again: nothing sent, not busy")
	}
	own = Own{ProxyRequests: 3}
	if _, px, ok := m.Flush(); !ok || px.Proxy.ProxyRequests != 3 || m.Busy() {
		t.Fatal("the proxy's own numbers moved: sent once, but not busy")
	}
}

func TestMeterOwnNeverFalls(t *testing.T) {
	own := Own{ProxyRequests: 10, LinesLost: 4, ConnectionsAccepted: 7}
	m, _ := newTestMeter(func() Own { return own })
	m.Flush()
	own = Own{ProxyRequests: 9, LinesLost: 1, ConnectionsAccepted: 8}
	_, px, ok := m.Flush()
	if !ok || px.Proxy.ProxyRequests != 10 || px.Proxy.LinesLost != 4 || px.Proxy.ConnectionsAccepted != 8 {
		t.Fatalf("%+v", px.Proxy)
	}
}

func TestMeterResend(t *testing.T) {
	m, _ := newTestMeter(nil)
	m.SetTable(tableOf(route1("r-1", "a:1")))
	m.Observe(Prefix{ID: "r-1", Status: 200, Backend: "a:1"})
	m.Flush()
	m.Resend()
	cs, _, ok := m.Flush()
	if len(cs) != 1 || !ok || cs[0].Counters.Status[1] != 1 {
		t.Fatalf("resend: %v %v", cs, ok)
	}
}

func TestMeterBigBackendListLosesBackends(t *testing.T) {
	m, _ := newTestMeter(nil)
	var addrs []string
	for i := 0; i < 1000; i++ {
		addrs = append(addrs, "10.88."+strconv.Itoa(i/200)+"."+strconv.Itoa(i%200)+":8080")
	}
	m.SetTable(tableOf(route1("r-1", addrs...)))
	for _, a := range addrs {
		m.Observe(Prefix{ID: "r-1", Status: 200, Backend: a})
	}
	cs, _, _ := m.Flush()
	if cs[0].Counters.Backends != nil {
		t.Fatal("a line that could pass the limit is sent without backends")
	}
	b, _ := json.Marshal(cs[0])
	if len(b) > sdk.MaxCounterLineBytes {
		t.Fatalf("line of %d bytes", len(b))
	}
}

func TestMeterMemory(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	m, _ := newTestMeter(nil)
	var rs []sdk.ProxyRoute
	for i := 0; i < 100; i++ {
		var addrs []string
		for j := 0; j < 5; j++ {
			addrs = append(addrs, "10.88."+strconv.Itoa(i)+"."+strconv.Itoa(j)+":8080")
		}
		rs = append(rs, route1("r-"+strconv.Itoa(i), addrs...))
	}
	m.SetTable(tableOf(rs...))
	for _, r := range rs {
		m.Observe(Prefix{ID: r.ID, Status: 200, Duration: time.Millisecond, Backend: r.Backends[0].Addr})
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("Meter of 100 routes with 5 backends: %d KiB", used/1024)
	if used > 300<<10 {
		t.Fatalf("Meter of 100 routes uses %d bytes, budget 0.3 MiB", used)
	}
	runtime.KeepAlive(m)
}

func BenchmarkObserve(b *testing.B) {
	m := NewMeter(nil, nil)
	m.SetTable(tableOf(route1("r-1", "10.88.3.7:8080", "10.88.3.8:8080")))
	p := Prefix{ID: "r-1", Status: 200, Duration: 12 * time.Millisecond, BytesIn: 400, BytesOut: 5000, Backend: "10.88.3.8:8080"}
	b.ReportAllocs()
	for b.Loop() {
		m.Observe(p)
	}
}

func BenchmarkObserveUnrouted(b *testing.B) {
	m := NewMeter(nil, nil)
	p := Prefix{Status: 404, BytesIn: 400, BytesOut: 150}
	b.ReportAllocs()
	for b.Loop() {
		m.Observe(p)
	}
}

func BenchmarkAdd(b *testing.B) {
	r := testReporter()
	line := []byte(`{"id":"r-1","s":200,"d":0.012,"i":400,"o":5000,"b":"s1","t":1.5,"m":"GET","h":"a.example","p":"/x?y=1","c":"1.2.3.4","r":"abc"}`)
	b.ReportAllocs()
	for b.Loop() {
		r.add(line)
		r.pend, r.pendBytes = r.pend[:0], 0
	}
}

func TestScanPrefix(t *testing.T) {
	line := `{"id":"r-1","s":-1,"d":1.5,"i":3,"o":4,"b":"x:1, y:2","f":"CH--","h":"a\"b","p":"/"}`
	s, ok := scanPrefix([]byte(line))
	if !ok || !s.complete || s.p.ID != "r-1" || s.p.Status != -1 || s.p.Duration != 1500*time.Millisecond || s.p.BytesIn != 3 || s.p.BytesOut != 4 ||
		s.p.Backend != "y:2" || string(s.term) != "CH--" {
		t.Fatalf("%+v %v", s, ok)
	}
	// Cut at every point: counted from the first byte at which the prefix is whole, never with a part of a value.
	end := len(`{"id":"r-1","s":-1,"d":1.5,"i":3,"o":4,"b":"x:1, y:2"`)
	for n := 1; n < len(line); n++ {
		s, ok := scanPrefix([]byte(line[:n]))
		if ok != (n >= end) {
			t.Fatalf("cut at %d: ok %v", n, ok)
		}
		if ok && (s.p.BytesOut != 4 || s.p.Backend != "y:2") {
			t.Fatalf("cut at %d: %+v", n, s.p)
		}
	}
	for _, bad := range []string{`{"id" "x"}`, `{"id":{"a":1}}`, `{"id":"x","s":2`} {
		if _, ok := scanPrefix([]byte(bad)); ok {
			t.Fatalf("%q must not scan", bad)
		}
	}
}
