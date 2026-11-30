package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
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
