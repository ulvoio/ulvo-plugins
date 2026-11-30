package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

const stubPage = "Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n"

func TestParseStub(t *testing.T) {
	s, err := parseStub([]byte(stubPage))
	if err != nil {
		t.Fatal(err)
	}
	if s != (stub{Accepts: 16630948, Requests: 31070465, Reading: 6, Writing: 179, Waiting: 106}) {
		t.Errorf("got %+v", s)
	}
	for _, bad := range []string{"", "<html>404</html>", "Active connections: x \na\n 1 1 1 \nReading: 0 Writing: 0 Waiting: 0"} {
		if _, err := parseStub([]byte(bad)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func page(accepts, requests, reading, writing int) []byte {
	return []byte("Active connections: 1 \nserver accepts handled requests\n " + itoa(accepts) + " " + itoa(accepts) + " " + itoa(requests) +
		" \nReading: " + itoa(reading) + " Writing: " + itoa(writing) + " Waiting: 0 \n")
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestOwnStats(t *testing.T) {
	var body []byte
	var fail bool
	var calls, lost uint64
	o := &ownStats{
		get: func(string) ([]byte, error) {
			if fail {
				return nil, errors.New("down")
			}
			return body, nil
		},
		calls: func() uint64 { return calls }, lost: func() uint64 { return lost },
	}
	// 110 requests in nginx, 10 of them ours (this read included); nginx said
	// it lost 2 log lines. Requests in progress (3 writing, even many HTTP/2
	// streams) are not lost lines: only the warnings count.
	body, calls, lost = page(40, 110, 1, 3), 10, 2
	got := o.read()
	if got.ProxyRequests != 100 || got.ConnectionsAccepted != 40 || got.LinesLost != 2 {
		t.Errorf("got %+v", got)
	}
	body = page(40, 130, 1, 22)
	if got = o.read(); got.LinesLost != 2 {
		t.Errorf("requests in progress counted as lost lines: %+v", got)
	}
	lost = 5
	if got = o.read(); got.LinesLost != 5 {
		t.Errorf("lost %+v, want 5", got)
	}
	// A proxy that counts nothing: zero, and a nil func is no failure.
	o2 := &ownStats{get: func(string) ([]byte, error) { return page(1, 5, 0, 1), nil }, calls: func() uint64 { return 5 }}
	if got = o2.read(); got.LinesLost != 0 || got.ProxyRequests != 0 {
		t.Errorf("got %+v", got)
	}
	// nginx started again: its counters began at 0, ours go on.
	body, calls = page(5, 12, 0, 1), 2
	if got = o.read(); got.ProxyRequests != 130 || got.ConnectionsAccepted != 45 {
		t.Errorf("after a restart: %+v", got)
	}
	// No page: the numbers are absent.
	fail = true
	if got = o.read(); got.ProxyRequests != 0 || got.ConnectionsAccepted != 0 || got.LinesLost != 0 {
		t.Errorf("want zero Own, got %+v", got)
	}
}

func TestConfStubAndLogOrder(t *testing.T) {
	c, err := confFor("/d", "/m.so", []listenSpec{
		{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true},
	}, sdk.ProxyTable{Limits: sdk.ProxyLimits{
		HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
		BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32,
	}})
	if err != nil {
		t.Fatal(err)
	}
	txt := c.text()
	if strings.Count(txt, "stub_status;") != 1 || !strings.Contains(txt, "listen unix:/d/ctl.sock;\n    access_log off;") {
		t.Error("stub_status must be once, on the control server")
	}
	// The format is valid JSON when nginx fills the variables, and the prefix comes first.
	i := strings.Index(txt, "log_format podos")
	f := txt[i : i+strings.Index(txt[i:], "';")]
	f = f[strings.Index(f, "'")+1:]
	r := strings.NewReplacer("$rid", "r-1", "$status", "200", "$request_time", "0.004", "$request_length", "10", "$bytes_sent", "20",
		"$upstream_addr", "10.0.0.2:80", "$msec", "1.5", "$request_method", "GET", "$host", "h", "$request_uri", "/", "$client", "c", "$request_id", "x", "$dec", "")
	var m map[string]any
	if err := json.Unmarshal([]byte(r.Replace(f)), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, f)
	}
	order := []string{`"id"`, `"s"`, `"d"`, `"i"`, `"o"`, `"b"`, `"t"`, `"m"`, `"h"`, `"p"`}
	last := -1
	for _, k := range order {
		at := strings.Index(f, k+":")
		if at <= last {
			t.Errorf("%s is out of order in %s", k, f)
		}
		last = at
	}
}
