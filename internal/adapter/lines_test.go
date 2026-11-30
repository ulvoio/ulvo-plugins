package adapter

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

func testReporter() *Reporter {
	r := NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
	r.Meter().SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1", Backends: []sdk.ProxyBackend{{Addr: "s1"}}}}})
	return r
}

func TestAddCountsACutLine(t *testing.T) {
	r := testReporter()
	r.add([]byte(`<134>x: {"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/` + "aaaa")) // cut inside the prefix: not counted
	r.add([]byte("no json here"))                                                  // not a request line: not counted
	r.add([]byte(`{"t":1.5,"id":"","s":404}`))                                     // no route took it: counted as unrouted
	if r.drop != 1 || len(r.pend) != 0 {
		t.Fatalf("drop %d pending %d, want 1 and 0", r.drop, len(r.pend))
	}
	if r.meter.LinesRead() != 1 || r.meter.unrouted[3] != 1 {
		t.Fatalf("lines read %d, unrouted %v, want 1 and one 404", r.meter.LinesRead(), r.meter.unrouted)
	}
}

func TestAddHAProxyClientAbortIsA499(t *testing.T) {
	r := testReporter()
	line := func(s, f string) []byte {
		return []byte(`{"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/","s":` + s + `,"d":0.1,"i":10,"o":0,"c":"1.2.3.4","b":"s1","r":"x","f":"` + f + `","z":"1"}`)
	}
	r.add(line("400", "CR--")) // the client left before its request was whole
	r.add(line("400", "PR--")) // a real bad request
	r.add(line("200", "CD--")) // the client left during a response already sent
	if len(r.pend) != 3 || r.pend[0].Status != 499 || r.pend[1].Status != 400 || r.pend[2].Status != 200 {
		t.Fatalf("pending %+v", r.pend)
	}
}

func TestAddAbortedRequestIsA499(t *testing.T) {
	r := testReporter()
	r.add([]byte(`{"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/","s":-1,"d":0.1,"i":10,"o":0,"c":"1.2.3.4","b":"-","r":"x"}`))
	r.add([]byte(`{"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/","s":200,"d":0.1,"i":10,"o":5,"c":"1.2.3.4","b":"s1","r":"y"}`))
	if len(r.pend) != 2 || r.pend[0].Status != 499 || r.pend[1].Status != 200 {
		t.Fatalf("pending %+v", r.pend)
	}
}

// A datagram cut after the prefix (S9) counts and, since round 15e (S24), is
// sent with what could be read: the path cut, or nothing but the prefix.
func TestAddCutAfterPrefixCounts(t *testing.T) {
	r := testReporter()
	pre := `{"id":"r-1","s":503,"d":0.25,"i":120,"o":4096,"b":"s1","h":"a.example","p":"/` + strings.Repeat("x", 100)
	r.add([]byte(pre))                                                  // cut in the path
	r.add([]byte(pre[:strings.Index(pre, `"b":"s1"`)+len(`"b":"s1"`)])) // cut right after the last prefix field
	rs := r.meter.routes["r-1"]
	if len(r.pend) != 2 || r.drop != 0 || r.pend[0].Path != "/"+strings.Repeat("x", 100) || r.pend[0].Host != "a.example" || r.pend[1].Path != "" {
		t.Fatalf("pending %+v drop %d, want both sent, the first with its cut path", r.pend, r.drop)
	}
	if rs.status[4] != 2 || rs.bytesIn != 240 || rs.bytesOut != 8192 || rs.latency[7] != 2 || rs.backends["s1"][0] != 2 || rs.backends["s1"][1] != 2 {
		t.Fatalf("counted %+v", *rs)
	}
}

func TestAddSkippedLineIsCountedNotSent(t *testing.T) {
	r := testReporter()
	t0 := time.Unix(1000, 0)
	r.meter.now = func() time.Time { return t0 }
	line := []byte(`{"id":"r-1","s":200,"d":0.001,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","p":"/","c":"1.2.3.4","r":"x"}`)
	for i := 0; i < 900; i++ {
		r.add(line)
	}
	rs := r.meter.routes["r-1"]
	if len(r.pend) != sdk.LineBurst || rs.skipped != 500 || rs.status[1] != 900 {
		t.Fatalf("sent %d skipped %d counted %d, want %d, 500, 900", len(r.pend), rs.skipped, rs.status[1], sdk.LineBurst)
	}
	if r.pend[0].Backend != "s1" || r.pend[0].Host != "a" {
		t.Fatalf("line %+v", r.pend[0])
	}
}
