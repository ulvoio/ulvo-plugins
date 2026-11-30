package adapter

import (
	"io"
	"log/slog"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func testReporter() *Reporter {
	return NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
}

func TestAddCountsACutLine(t *testing.T) {
	r := testReporter()
	r.add([]byte(`<134>x: {"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/` + "aaaa")) // cut by the datagram size
	r.add([]byte("no json here"))                                                  // not a request line: not counted
	r.add([]byte(`{"t":1.5,"id":"","s":404}`))                                     // no route took it: not counted
	if r.drop != 1 || len(r.pend) != 0 {
		t.Fatalf("drop %d pending %d, want 1 and 0", r.drop, len(r.pend))
	}
}

func TestAddHAProxyClientAbortIsA499(t *testing.T) {
	r := testReporter()
	line := func(s, f string) []byte {
		return []byte(`{"t":1.5,"id":"r-1","m":"GET","h":"a","p":"/","s":` + s + `,"d":0.1,"i":10,"o":0,"c":"1.2.3.4","b":"s1","r":"x","f":"` + f + `","z":"1"}`)
	}
	r.add(line("400", "CH--")) // the client left while the server was slow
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
