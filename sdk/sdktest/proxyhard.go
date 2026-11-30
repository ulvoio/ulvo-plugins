package sdktest

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// RunProxyHardening runs the hardening suite of the proxy extension point
// (PROTOCOL.md, section 15; the requirements are the list "What the proxy is
// told"). A plugin that loses one line fails here.
func RunProxyHardening(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyHardeningCases)
}

// ProxyHardeningCases lists the names of the cases of RunProxyHardening.
func ProxyHardeningCases() []string { return caseNames(proxyHardeningCases) }

var proxyHardeningCases = []pcase{
	{"tls_1_0_and_1_1_refused", hardTLSVersions},
	{"no_version_in_server_or_error_pages", hardNoVersion},
	{"transfer_encoding_with_content_length_refused", hardTEandCL},
	{"transfer_encoding_with_content_length_framed_once", hardTEandCLFramedOnce},
	{"doubled_host_refused", hardDoubledHost},
	{"header_name_with_underscore_dropped", hardUnderscore},
	{"oversized_header_refused", hardOversizedHeader},
	{"oversized_uri_refused", hardOversizedURI},
	{"http2_max_streams_honoured", hardHTTP2Streams},
	{"slow_headers_cut_at_the_timeout", hardSlowHeaders},
}

// hardFixture applies one TLS host and one plain route.
func hardFixture(t *testing.T, f *pfx) *backend {
	f.limits.HeaderTimeoutSeconds = 2
	f.limits.HTTP2MaxStreams = 4
	b := newBackend(t, "app", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-app", "app.example.com", "/", b)))
	return b
}

func hardTLSVersions(t *testing.T, f *pfx) {
	hardFixture(t, f)
	for _, v := range []struct {
		name string
		ver  uint16
	}{{"1.0", tls.VersionTLS10}, {"1.1", tls.VersionTLS11}} {
		if _, got, err := f.handshake("app.example.com", v.ver, v.ver); err == nil {
			t.Errorf("TLS %s was accepted (negotiated %#x)", v.name, got)
		}
	}
	for _, v := range []struct {
		name string
		ver  uint16
	}{{"1.2", tls.VersionTLS12}, {"1.3", tls.VersionTLS13}} {
		if _, _, err := f.handshake("app.example.com", v.ver, v.ver); err != nil {
			t.Errorf("TLS %s must be accepted: %v", v.name, err)
		}
	}
}

var (
	versionInServer = regexp.MustCompile(`\d+\.\d+`)
	proxyName       = regexp.MustCompile(`(?i)nginx|haproxy|traefik|envoy|caddy|openresty|golang|go-http`)
)

func hardNoVersion(t *testing.T, f *pfx) {
	hardFixture(t, f)
	probes := map[string]string{
		"unknown host (404)":      "GET / HTTP/1.1\r\nHost: nope.example.com\r\nConnection: close\r\n\r\n",
		"invalid request (400)":   "GET / HTTP/1.1\r\nHost: app.example.com\r\nPodos-X: 1\r\nConnection: close\r\n\r\n",
		"broken request line":     "GARBAGE\r\n\r\n",
		"served request":          "GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
		"body over the limit 413": "POST / HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 99999999999\r\nConnection: close\r\n\r\n",
	}
	for label, payload := range probes {
		_, raw := f.raw(false, "", payload)
		if raw == "" {
			continue // closing the connection says nothing
		}
		head, body, _ := strings.Cut(raw, "\r\n\r\n")
		for _, line := range strings.Split(head, "\r\n") {
			k, v, _ := strings.Cut(line, ":")
			if strings.EqualFold(k, "Server") && (versionInServer.MatchString(v) || proxyName.MatchString(v)) {
				t.Errorf("%s: the Server header names the software or its version: %q", label, v)
			}
		}
		if label != "served request" && (versionInServer.MatchString(body) || proxyName.MatchString(body)) {
			t.Errorf("%s: the error page names the software or a version: %.200q", label, body)
		}
	}
	// The same over TLS.
	_, raw := f.raw(true, "app.example.com", "GET / HTTP/1.1\r\nHost: nope.example.com\r\nConnection: close\r\n\r\n")
	if h := parseRaw(raw); h != nil {
		if s := h.Header.Get("Server"); s != "" && (versionInServer.MatchString(s) || proxyName.MatchString(s)) {
			t.Errorf("https: the Server header names the software or its version: %q", s)
		}
	}
}

func hardTEandCL(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	payload := "POST /x HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
	for _, useTLS := range []bool{false, true} {
		if st, _ := f.raw(useTLS, "app.example.com", payload); st != 400 && st != 0 {
			t.Errorf("Transfer-Encoding with Content-Length (tls=%v): want 400 or a closed connection, got %d", useTLS, st)
		}
	}
	if b.count() != 0 {
		t.Errorf("a request with Transfer-Encoding and Content-Length reached the backend")
	}
}

func hardDoubledHost(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	for _, useTLS := range []bool{false, true} {
		st, _ := f.raw(useTLS, "app.example.com", "GET / HTTP/1.1\r\nHost: app.example.com\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n")
		if st != 400 && st != 0 {
			t.Errorf("a doubled Host header (tls=%v): want 400 or a closed connection, got %d", useTLS, st)
		}
	}
	if b.count() != 0 {
		t.Errorf("a request with two Host headers reached the backend")
	}
}

func hardUnderscore(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	st, _ := f.raw(false, "", "GET / HTTP/1.1\r\nHost: app.example.com\r\nX_Forwarded_For: 6.6.6.6\r\nX-Ok: fine\r\nConnection: close\r\n\r\n")
	if st != 200 && st != 400 {
		t.Fatalf("a header name with an underscore: want 200 (dropped) or 400, got %d", st)
	}
	for _, s := range b.seen() {
		for k := range s.Header {
			if strings.Contains(k, "_") {
				t.Errorf("the backend got the header %q", k)
			}
		}
		if st == 200 && s.Header.Get("X-Ok") != "fine" {
			t.Errorf("the other headers must pass: X-Ok = %q", s.Header.Get("X-Ok"))
		}
	}
}

func hardOversizedHeader(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	big := strings.Repeat("a", f.limits.HeaderBytes+4096)
	st, _ := f.raw(false, "", "GET / HTTP/1.1\r\nHost: app.example.com\r\nX-Big: "+big+"\r\nConnection: close\r\n\r\n")
	if st != 0 && (st < 400 || st > 499) {
		t.Errorf("a header over header_bytes: want a 4xx answer or a closed connection, got %d", st)
	}
	var many strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&many, "X-H%d: v\r\n", i)
	}
	st, _ = f.raw(false, "", "GET / HTTP/1.1\r\nHost: app.example.com\r\n"+many.String()+"Connection: close\r\n\r\n")
	if st != 0 && (st < 400 || st > 499) {
		t.Errorf("600 header lines: want a 4xx answer or a closed connection, got %d", st)
	}
	if b.count() != 0 {
		t.Errorf("an oversized header reached the backend")
	}
	if st, _ := f.raw(false, "", "GET / HTTP/1.1\r\nHost: app.example.com\r\nX-Small: a\r\nConnection: close\r\n\r\n"); st != 200 {
		t.Errorf("a normal request after that: want 200, got %d", st)
	}
}

func hardOversizedURI(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	st, _ := f.raw(false, "", "GET /"+strings.Repeat("a", f.limits.HeaderBytes+4096)+" HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
	if st != 0 && (st < 400 || st > 499) {
		t.Errorf("a URI over header_bytes: want a 4xx answer or a closed connection, got %d", st)
	}
	if b.count() != 0 {
		t.Errorf("a request with an oversized URI reached the backend")
	}
}

// hardHTTP2Streams reads the SETTINGS frame the proxy sends and checks
// SETTINGS_MAX_CONCURRENT_STREAMS against http2_max_streams.
func hardHTTP2Streams(t *testing.T, f *pfx) {
	hardFixture(t, f)
	c, err := net.DialTimeout("tcp", f.core.HTTPSAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: "app.example.com", RootCAs: f.core.CAPool(), NextProtos: []string{"h2"}})
	_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if tc.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatalf("the proxy must offer h2 on 443, negotiated %q", tc.ConnectionState().NegotiatedProtocol)
	}
	// Client preface and an empty SETTINGS frame.
	_, _ = io.WriteString(tc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	_, _ = tc.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
	for i := 0; i < 10; i++ {
		var hd [9]byte
		if _, err := io.ReadFull(tc, hd[:]); err != nil {
			t.Fatalf("no SETTINGS frame from the proxy: %v", err)
		}
		n := int(hd[0])<<16 | int(hd[1])<<8 | int(hd[2])
		payload := make([]byte, n)
		if _, err := io.ReadFull(tc, payload); err != nil {
			t.Fatal(err)
		}
		if hd[3] != 4 || hd[4]&1 != 0 { // not a SETTINGS frame, or an ack
			continue
		}
		for j := 0; j+6 <= len(payload); j += 6 {
			if binary.BigEndian.Uint16(payload[j:]) == 3 {
				got := binary.BigEndian.Uint32(payload[j+2:])
				if got == 0 || int(got) > f.limits.HTTP2MaxStreams {
					t.Errorf("SETTINGS_MAX_CONCURRENT_STREAMS is %d, want 1 to %d (http2_max_streams)", got, f.limits.HTTP2MaxStreams)
				}
				return
			}
		}
		t.Fatalf("the proxy's SETTINGS frame has no SETTINGS_MAX_CONCURRENT_STREAMS: the default of the software would apply")
	}
	t.Fatalf("no SETTINGS frame from the proxy")
}

func hardSlowHeaders(t *testing.T, f *pfx) {
	b := hardFixture(t, f)
	c, err := f.dialRaw(false, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: app.example.com\r\n") // the head never ends
	_ = c.SetReadDeadline(time.Now().Add(time.Duration(f.limits.HeaderTimeoutSeconds)*time.Second + 6*time.Second))
	_, err = io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("a client that never finishes its headers was not cut after header_timeout_seconds=%d (waited %s)", f.limits.HeaderTimeoutSeconds, time.Since(start).Round(time.Second))
	}
	if b.count() != 0 {
		t.Errorf("an unfinished request reached the backend")
	}
}
