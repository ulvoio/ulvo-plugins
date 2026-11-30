package sdktest

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// postRaw sends a POST of n bytes with Content-Length, or chunked (in chunks
// of 64 KiB), and returns the status the proxy answered.
func (f *pfx) postRaw(useTLS bool, host string, n int, chunked bool) int {
	body := strings.Repeat("b", n)
	head := "POST /up HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n"
	if !chunked {
		st, _ := f.raw(useTLS, host, head+fmt.Sprintf("Content-Length: %d\r\n\r\n", n)+body)
		return st
	}
	var b strings.Builder
	b.WriteString(head + "Transfer-Encoding: chunked\r\n\r\n")
	for off := 0; off < n; off += 65536 {
		end := min(off+65536, n)
		fmt.Fprintf(&b, "%x\r\n%s\r\n", end-off, body[off:end])
	}
	b.WriteString("0\r\n\r\n")
	st, _ := f.raw(useTLS, host, b.String())
	return st
}

// caseBodyLimitMiB: the limit of a route is enforced at the sizes of real
// uploads, not only at a few KiB. A body of 3 MiB passes on a route whose
// limit is 32 MiB (Content-Length and chunked, over HTTP and HTTPS) and the
// backend receives every byte; on a route whose limit is 1 MiB it is refused
// (413) and never reaches the backend. A plain-HTTP request with a big body to
// a host that redirects gets the 308, and a big body to an unknown host the
// 404: no backend sees either.
func caseBodyLimitMiB(t *testing.T, f *pfx) {
	const mib = 1 << 20
	var got atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Add(n)
		_, _ = io.WriteString(w, "ok")
	}
	big, small, redir := newBackend(t, "big", count), newBackend(t, "small", count), newBackend(t, "redir", count)
	rb := rt("r-big", "big.example.com", "/", big) // limit 32 MiB (the core's default)
	rs := rt("r-small", "small.example.com", "/", small)
	rs.MaxBodyBytes = mib
	rr := rt("r-redir", "redir.example.com", "/", redir)
	rr.AllowPlainHTTP = false
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("big.example.com", false, false), f.tlsHost("redir.example.com", true, false)}, rb, rs, rr))

	for _, chunked := range []bool{false, true} {
		kind := map[bool]string{false: "Content-Length", true: "chunked"}[chunked]
		for _, tls := range []bool{false, true} {
			scheme := map[bool]string{false: "HTTP", true: "HTTPS"}[tls]
			got.Store(0)
			if st := f.postRaw(tls, "big.example.com", 3*mib, chunked); st != 200 {
				t.Errorf("%s 3 MiB over %s to a route with a limit of 32 MiB: want 200, got %d", kind, scheme, st)
			} else if g := got.Load(); g != 3*mib {
				t.Errorf("%s 3 MiB over %s: the backend received %d bytes, want %d", kind, scheme, g, 3*mib)
			}
		}
		before := small.count()
		_, chunkedGap := f.skip["body_limit_at_mebibyte_sizes/chunked_over_limit"]
		if st := f.postRaw(false, "small.example.com", 3*mib, chunked); st != 413 && !(chunked && chunkedGap) {
			t.Errorf("%s 3 MiB to a route with a limit of 1 MiB: want 413, got %d", kind, st)
		}
		// A chunked body is streamed, so the backend may see the request begin
		// before the limit is hit; only Content-Length is refused up front.
		if !chunked && small.count() != before {
			t.Errorf("%s 3 MiB over a limit of 1 MiB reached the backend", kind)
		}
		if st := f.postRaw(false, "small.example.com", mib, chunked); st != 200 {
			t.Errorf("%s exactly 1 MiB to a route with a limit of 1 MiB: want 200, got %d", kind, st)
		}
		if st := f.postRaw(false, "redir.example.com", 3*mib, chunked); st != 308 {
			t.Errorf("%s 3 MiB over plain HTTP to a host that redirects: want 308, got %d", kind, st)
		}
		if st := f.postRaw(false, "nobody.example.com", 3*mib, chunked); st != 404 {
			t.Errorf("%s 3 MiB to an unknown host: want 404, got %d", kind, st)
		}
	}
	if redir.count() != 0 {
		t.Errorf("a redirected or refused request reached the backend")
	}
}
