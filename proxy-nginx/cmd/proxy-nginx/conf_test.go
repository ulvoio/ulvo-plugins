package main

import (
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// A header block of about 30 KiB must fit when header_bytes is 32768: one
// header line has to fit one large buffer, so the buffer is header_bytes.
func TestHeaderBuffersFollowHeaderBytes(t *testing.T) {
	for _, tc := range []struct {
		bytes int
		want  string
	}{{32768, "large_client_header_buffers 1 32k;"}, {65536, "large_client_header_buffers 1 64k;"}, {4096, "large_client_header_buffers 1 4k;"}} {
		c, err := confFor("/d", "/m.so", []listenSpec{
			{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true},
		}, sdk.ProxyTable{Limits: sdk.ProxyLimits{
			HeaderBytes: tc.bytes, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.text(); !strings.Contains(got, "client_header_buffer_size 4k;\n  "+tc.want+"\n") {
			t.Errorf("header_bytes %d: want %q in the configuration", tc.bytes, tc.want)
		}
	}
}

func testConf(t *testing.T) string {
	t.Helper()
	c, err := confFor("/d", "/m.so", []listenSpec{
		{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true},
	}, sdk.ProxyTable{Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
		BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32}})
	if err != nil {
		t.Fatal(err)
	}
	return c.text()
}

// S8 and S9: the log format has no query and no header but User-Agent and
// Referer; the long text is cut by maps before it is written.
func TestLogFormatHasNoQueryAndOnlyTwoHeaders(t *testing.T) {
	txt := testConf(t)
	i := strings.Index(txt, "log_format ulvo")
	f := txt[i : i+strings.Index(txt[i:], "';")]
	for _, bad := range []string{"$request_uri", "$uri", "$args", "$query_string", "$request ", "$http_cookie", "$http_authorization",
		"$http_x_forwarded_for", "$cookie_", "$sent_http_", "$upstream_http_", "$remote_user", "$request_body"} {
		if strings.Contains(f, bad) {
			t.Errorf("the log format has %s", bad)
		}
	}
	for _, m := range regexp.MustCompile(`\$http_[a-z_]+`).FindAllString(f, -1) {
		t.Errorf("the log format has the header variable %s directly: a map must cut it", m)
	}
	for _, want := range []string{`"p":"$pd_path"`, `"ua":"$pd_ua"`, `"rf":"$pd_rf"`, `"u":"$upstream_response_time"`, `"n":"$pd_reason"`} {
		if !strings.Contains(f, want) {
			t.Errorf("the log format lacks %s", want)
		}
	}
	// the headers that the maps read are those two only
	for _, m := range regexp.MustCompile(`map \$(http_[a-z_]+) \$pd_`).FindAllStringSubmatch(txt, -1) {
		if m[1] != "http_user_agent" && m[1] != "http_referer" {
			t.Errorf("a log map reads %s", m[1])
		}
	}
	for _, want := range []string{`[^?]{0,512}`, `.{0,256}`, `https?://[^/?#@]{1,128}`} {
		if !strings.Contains(txt, want) {
			t.Errorf("the configuration lacks the cut %s", want)
		}
	}
	if !strings.Contains(txt, "error_log stderr warn;") {
		t.Errorf("error_log is not at warn")
	}
	// the path is the last text of the line, so that a cut loses only its end
	if strings.Index(f, `"p":`) < strings.Index(f, `"rf":`) || strings.Index(f, `"b":`) > strings.Index(f, `"n":`) {
		t.Errorf("order of the keys: %s", f)
	}
}

// Every reason of the map is in the closed list.
func TestReasonMapUsesTheClosedList(t *testing.T) {
	txt := testConf(t)
	i := strings.Index(txt, "$pd_reason {")
	block := txt[i : i+strings.Index(txt[i:], "  }\n")]
	n := 0
	for _, m := range regexp.MustCompile(`"\s+([a-z_]+);`).FindAllStringSubmatch(block, -1) {
		n++
		ok := false
		for _, r := range sdk.Reasons {
			ok = ok || r == m[1]
		}
		if !ok {
			t.Errorf("reason %q is not in the closed list", m[1])
		}
	}
	// connect_timeout has no conformance case on a real proxy; bad_request (the
	// guarded host's 400), rule and address (round 15f), password, rate and busy
	// (round 15f-2), origin_lock (round 14c) and wake_timeout and wake_refused
	// (round 11a) have
	if n != 15 || strings.Contains(block, "connect_timeout") {
		t.Errorf("%d reasons in the map, want the 15 that have a case", n)
	}
	// the cheap exit for 1xx to 3xx comes first: the other patterns are not run
	if strings.Index(block, `"~^[123]" "";`) < 0 || strings.Index(block, `"~^[123]" "";`) > strings.Index(block, "no_backend") {
		t.Errorf("the 1xx-3xx line is not first: %s", block)
	}
}
