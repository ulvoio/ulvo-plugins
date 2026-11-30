package sdktest

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// caseHeadWithinLimit: with header_bytes at 32768 (the value of every proxy), a
// header block of about 30 KiB is accepted and arrives intact: once as one
// long header value, once as several headers adding up to it; on HTTP/1.1
// and on HTTP/2.
func caseHeadWithinLimit(t *testing.T, f *pfx) {
	f.limits.HeaderBytes = 32768
	b := newBackend(t, "app", nil)
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-head", "app.example.com", "/", b)))

	pattern := strings.Repeat("abcdefghij", 3000) // 30000 bytes
	one := http.Header{"X-Long": {pattern}}
	several := http.Header{}
	for i := 0; i < 6; i++ {
		several[fmt.Sprintf("X-Part-%d", i)] = []string{pattern[i*5000 : (i+1)*5000]}
	}
	for _, c := range []struct {
		name, scheme string
		h2           bool
	}{{"HTTP/1.1", "http", false}, {"HTTP/2", "https", true}} {
		for _, hc := range []struct {
			name string
			hdr  http.Header
		}{{"one long value", one}, {"several headers", several}} {
			before := b.count()
			a, err := f.do(f.client(c.h2), "GET", c.scheme, "app.example.com", "/", hc.hdr, nil)
			if err != nil {
				t.Errorf("%s, %s (about 30 KiB): %v", c.name, hc.name, err)
				continue
			}
			if a.StatusCode != 200 || b.count() != before+1 {
				t.Errorf("%s, %s (about 30 KiB): want 200 and the backend reached, got %d (backend requests %d, was %d)", c.name, hc.name, a.StatusCode, b.count(), before)
				continue
			}
			got := b.last().Header
			for k, v := range hc.hdr {
				if got.Get(k) != v[0] {
					t.Errorf("%s, %s: header %s arrived changed (%d bytes, sent %d)", c.name, hc.name, k, len(got.Get(k)), len(v[0]))
				}
			}
		}
	}
}
