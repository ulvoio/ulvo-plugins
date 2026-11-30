package main

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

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

// The line the real log_format produces goes through the shared prefix
// scanner: whole, cut in the path, cut inside the prefix, and with the
// upstream address nginx writes when there is none or several.
func TestRealFormatThroughThePrefixScanner(t *testing.T) {
	c, err := confFor("/d", "/m.so", []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true}},
		sdk.ProxyTable{Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32}})
	if err != nil {
		t.Fatal(err)
	}
	txt := c.text()
	i := strings.Index(txt, "log_format podos")
	f := txt[i : i+strings.Index(txt[i:], "';")]
	f = f[strings.Index(f, "'")+1:]
	line := func(status, upstream string) string {
		return strings.NewReplacer("$rid", "r-1", "$status", status, "$request_time", "0.250", "$request_length", "120",
			"$bytes_sent", "4096", "$upstream_addr", upstream, "$msec", "1.5", "$pd_method", "GET", "$pd_host", "a.example",
			"$pd_path", "/x", "$client", "1.2.3.4", "$request_id", "rid", "$dec", "", "$pd_reason", "", "$upstream_response_time", "0.010",
			"$pd_ua", "ua/1", "$pd_rf", "https://ref.example").Replace(f)
	}
	rep := adapter.NewReporter(slog.New(slog.NewTextHandler(io.Discard, nil)), func() map[string]int { return nil }, func() *sdk.Client { return nil })
	rep.Meter().SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1",
		Backends: []sdk.ProxyBackend{{Addr: "10.0.0.2:80"}, {Addr: "10.0.0.3:80"}}}}})
	whole := line("200", "10.0.0.2:80")
	cutPath := whole[:strings.Index(whole, `"p":"/x`)+len(`"p":"/`)]
	cutInPrefix := whole[:strings.Index(whole, `"b":`)+len(`"b":"10.0`)]
	rep.Read(&oneShot{dgrams: [][]byte{
		[]byte(whole), []byte(cutPath), []byte(cutInPrefix),
		[]byte(line("502", "10.0.0.2:80, 10.0.0.3:80")), // two tried: the last answered
		[]byte(line("200", "10.0.0.2:80 : 10.0.0.3:80")),
		[]byte(line("404", "-")), // nginx answered itself
	}})
	cs, _, _ := rep.Meter().Flush()
	if len(cs) != 1 || cs[0].Counters == nil {
		t.Fatalf("counter lines %+v", cs)
	}
	got := cs[0].Counters
	if rep.Meter().LinesRead() != 5 || got.Status[1] != 3 || got.Status[4] != 1 || got.Status[3] != 1 {
		t.Errorf("status %v, lines read %d", got.Status, rep.Meter().LinesRead())
	}
	if got.ByProxy != 1 || got.Backends["10.0.0.2:80"] != [2]uint64{2, 0} || got.Backends["10.0.0.3:80"] != [2]uint64{2, 1} {
		t.Errorf("by proxy %d, backends %v", got.ByProxy, got.Backends)
	}
	if got.BytesIn != 5*120 || got.BytesOut != 5*4096 {
		t.Errorf("bytes %d in, %d out", got.BytesIn, got.BytesOut)
	}
}
