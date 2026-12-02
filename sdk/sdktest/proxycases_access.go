package sdktest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The conformance group "access" (round 15e, PROTOCOL.md 13.10): what a request
// line holds, in the same words for every proxy. The cases run against the
// real plugin. A proxy that cannot pass one lists it in ProxyTarget.Skip with
// the reason; the sub-cases of access_line_reasons are skipped by the name
// "access_line_reasons/<reason>".

// RunProxyAccess runs the group "access" alone.
func RunProxyAccess(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyAccessCases)
}

// ProxyAccessCases lists the names of the cases of the group "access".
func ProxyAccessCases() []string { return caseNames(proxyAccessCases) }

var proxyAccessCases = []pcase{
	{"access_line_fields", caseAccessFields},
	{"access_line_long_url", caseAccessLongURL},
	{"access_line_reasons", caseAccessReasons},
	{"access_line_tls_and_hostile", caseAccessTLSAndHostile},
	{"access_mode_off_and_errors", caseAccessModes},
}

// subSkip skips the sub-case name when the plugin lists "<case>/<name>" in Skip.
func (f *pfx) subSkip(t *testing.T, name string) {
	if why, ok := f.skip[name]; ok {
		t.Skipf("known gap of this plugin: %s", why)
	}
}

// waitLines waits until route id has at least n lines that pass keep, and
// returns them.
func (f *pfx) waitLines(t *testing.T, id string, n int, keep func(sdk.ProxyLine) bool) []sdk.ProxyLine {
	t.Helper()
	var out []sdk.ProxyLine
	waitUntil(t, 15*time.Second, fmt.Sprintf("%d request lines of %s", n, id), func() bool {
		out = out[:0]
		for _, l := range f.core.ProxyLines(id) {
			if l.Method != "" && keep(l) {
				out = append(out, l)
			}
		}
		return len(out) >= n
	})
	return out
}

func anyLine(sdk.ProxyLine) bool { return true }

var ridShape = regexp.MustCompile(`^[0-9a-f-]{1,36}$`)

// caseAccessFields: every optional field of the line, the canary in a query
// and in a referer's path appears nowhere, and a hostile user agent leaves one
// line with the true status.
func caseAccessFields(t *testing.T, f *pfx) {
	b := newBackend(t, "app", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		code := 200
		if strings.HasPrefix(r.URL.Path, "/s/404") {
			code = 404
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("ok"))
	})
	f.apply(f.table(nil, rt("r-f", "app.example.com", "/", b)))

	a, err := f.do(f.client(false), "GET", "http", "app.example.com", "/p/q?canary=CANARYQ1&n=2", http.Header{
		"User-Agent": {"ua-probe/1.0 (conformance)"},
		"Referer":    {"https://Ref.Example.com:8443/reset/TOKEN123?x=CANARYR1#frag"},
	}, nil)
	if err != nil || a.StatusCode != 200 {
		t.Fatalf("request: %v %v", a, err)
	}
	ls := f.waitLines(t, "r-f", 1, func(l sdk.ProxyLine) bool { return l.Path == "/p/q" })
	l := ls[0]
	if l.Method != "GET" || l.Host != "app.example.com" || l.Status != 200 || l.Client != "127.0.0.1" || l.Backend != b.addr ||
		l.Time.IsZero() || l.BytesIn <= 0 || l.BytesOut <= 0 || l.DurationMS < 30 || l.Reason != "" {
		t.Errorf("line %+v", l)
	}
	if l.UserAgent != "ua-probe/1.0 (conformance)" {
		t.Errorf("user_agent %q", l.UserAgent)
	}
	if l.Referer != "https://Ref.Example.com:8443" && l.Referer != "https://ref.example.com:8443" {
		t.Errorf("referer %q: want scheme://host[:port] only", l.Referer)
	}
	if l.UpstreamMS < 20 || l.UpstreamMS > 5000 {
		t.Errorf("upstream_ms %d, the backend took about 40", l.UpstreamMS)
	}
	if !ridShape.MatchString(l.RequestID) || b.last().Header.Get("X-Request-Id") != l.RequestID {
		t.Errorf("request_id %q, the backend saw %q", l.RequestID, b.last().Header.Get("X-Request-Id"))
	}

	// a long user agent is cut at 256 bytes
	long := strings.Repeat("U", 1000)
	f.get("http", "app.example.com", "/long-ua", http.Header{"User-Agent": {long}})
	ls = f.waitLines(t, "r-f", 1, func(l sdk.ProxyLine) bool { return l.Path == "/long-ua" })
	if n := len(ls[0].UserAgent); n == 0 || n > sdk.MaxUserAgentBytes {
		t.Errorf("long user agent: %d bytes kept, want 1 to %d", n, sdk.MaxUserAgentBytes)
	}

	// S1: quotes, a backslash and a fake status in the user agent
	hostile := `a"b\c","status":200,"s":200,"id":"r-x"}` + "\t" + `{"x":"`
	before := len(f.core.ProxyLines("r-f"))
	st, _ := f.raw(false, "", "GET /s/404 HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: "+hostile+"\r\nConnection: close\r\n\r\n")
	if st != 404 {
		t.Fatalf("the hostile request was answered %d, want 404", st)
	}
	ls = f.waitLines(t, "r-f", 1, func(l sdk.ProxyLine) bool { return l.Path == "/s/404" })
	time.Sleep(1500 * time.Millisecond)
	ls = f.waitLines(t, "r-f", 1, func(l sdk.ProxyLine) bool { return l.Path == "/s/404" })
	if len(ls) != 1 || ls[0].Status != 404 || ls[0].ID != "r-f" || len(f.core.ProxyLines("r-f")) != before+1 || len(ls[0].UserAgent) > sdk.MaxUserAgentBytes {
		t.Errorf("hostile user agent: %d lines, first %+v, lines before %d now %d", len(ls), ls[0], before, len(f.core.ProxyLines("r-f")))
	}

	// no canary anywhere in what was sent
	all, _ := json.Marshal(f.core.ProxyLines(""))
	for _, c := range []string{"CANARYQ1", "CANARYR1", "TOKEN123", "frag", "canary="} {
		if strings.Contains(string(all), c) {
			t.Errorf("%q reached a request line", c)
		}
	}
}

// caseAccessLongURL: a 7 KB path and a 4 KB user agent of bytes that grow
// when escaped leave ONE line with the path cut (S24). The bytes are quotes
// and backslashes (two-fold): nginx refuses control characters in a header
// and in the request line, so the six-fold bytes of the review cannot reach
// the log through nginx; a proxy that lets them through is covered by the
// shorter caps all the same.
func caseAccessLongURL(t *testing.T, f *pfx) {
	b := statusBackend(t, "app")
	f.apply(f.table(nil, rt("r-l", "app.example.com", "/", b)))
	path := "/s/" + strings.Repeat(`"\`, 3500)
	ua := strings.Repeat(`"\`, 2048)
	st, _ := f.raw(false, "", "GET "+path+" HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: "+ua+"\r\nConnection: close\r\n\r\n")
	if st != 200 {
		t.Fatalf("the long request was answered %d, want 200", st)
	}
	long := func(l sdk.ProxyLine) bool { return strings.HasPrefix(l.Path, "/s/") }
	f.waitLines(t, "r-l", 1, long)
	time.Sleep(1500 * time.Millisecond)
	ls := f.waitLines(t, "r-l", 1, long)
	if len(ls) != 1 {
		t.Fatalf("%d lines for one request", len(ls))
	}
	if n := len(ls[0].Path); n > sdk.MaxPathBytes || n < 100 || len(ls[0].UserAgent) > sdk.MaxUserAgentBytes || ls[0].Status != 200 || ls[0].Client != "127.0.0.1" {
		t.Errorf("line: path %d bytes, user agent %d bytes, %+v", len(ls[0].Path), len(ls[0].UserAgent), ls[0])
	}
	rc, ok := f.core.RouteCounters("r-l")
	if !ok || sumOf(rc.Status) < 1 {
		t.Errorf("the request was not counted: %+v", rc)
	}
}

// caseAccessReasons: one sub-case per reason, and the lines of an answer the
// proxy did not make carry none.
func caseAccessReasons(t *testing.T, f *pfx) {
	dead := newBackend(t, "dead", nil)
	_ = dead.ln.Close()
	slow := newBackend(t, "slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(8 * time.Second):
		case <-r.Context().Done():
		}
		_, _ = w.Write([]byte("late"))
	})
	closer := closingBackend(t)
	garbled := garbledBackend(t)
	own := newBackend(t, "own", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte("my own bad gateway"))
	})
	okb := newBackend(t, "ok", nil)

	limited := rt("r-bl", "big.example.com", "/", okb)
	limited.MaxBodyBytes = 1000
	timed := rt("r-rt", "slow.example.com", "/", slow)
	timed.ResponseTimeoutSeconds = 1
	f.apply(f.table(nil,
		rt("r-nb", "none.example.com", "/"),
		rt("r-cr", "refused.example.com", "/", dead),
		timed,
		rt("r-bc", "closer.example.com", "/", closer),
		rt("r-bg", "garbled.example.com", "/", garbled),
		limited,
		rt("r-cc", "leaves.example.com", "/", slow),
		rt("r-own", "own.example.com", "/", own),
		rt("r-ok", "ok.example.com", "/", okb),
	))
	one := func(id string) sdk.ProxyLine {
		t.Helper()
		return f.waitLines(t, id, 1, anyLine)[0]
	}
	want := func(t *testing.T, id, reason string, status int) {
		t.Helper()
		l := one(id)
		if l.Reason != reason || (status != 0 && l.Status != status) {
			t.Errorf("%s: status %d reason %q, want %d and %q", id, l.Status, l.Reason, status, reason)
		}
	}

	t.Run(sdk.ReasonNoBackend, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonNoBackend)
		if a := f.get("http", "none.example.com", "/", nil); a.StatusCode != 503 {
			t.Fatalf("no replica: want 503, got %d", a.StatusCode)
		}
		want(t, "r-nb", sdk.ReasonNoBackend, 503)
	})
	t.Run(sdk.ReasonConnectRefused, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonConnectRefused)
		if a := f.get("http", "refused.example.com", "/", nil); a.StatusCode != 502 {
			t.Fatalf("refused connection: want 502, got %d", a.StatusCode)
		}
		want(t, "r-cr", sdk.ReasonConnectRefused, 502)
	})
	t.Run(sdk.ReasonResponseTimeout, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonResponseTimeout)
		c := f.client(false)
		c.Timeout = 30 * time.Second
		a, err := f.do(c, "GET", "http", "slow.example.com", "/", nil, nil)
		if err != nil || a.StatusCode != 504 {
			t.Fatalf("sleeping backend: want 504, got %v %v", a, err)
		}
		want(t, "r-rt", sdk.ReasonResponseTimeout, 504)
	})
	t.Run(sdk.ReasonBackendClosed, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonBackendClosed)
		if a := f.get("http", "closer.example.com", "/", nil); a.StatusCode != 502 {
			t.Fatalf("backend that closes: want 502, got %d", a.StatusCode)
		}
		want(t, "r-bc", sdk.ReasonBackendClosed, 502)
	})
	t.Run(sdk.ReasonBackendClosed+"_invalid_answer", func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonBackendClosed+"_invalid_answer")
		if a := f.get("http", "garbled.example.com", "/", nil); a.StatusCode != 502 {
			t.Fatalf("backend with a malformed header line: want 502, got %d", a.StatusCode)
		}
		want(t, "r-bg", sdk.ReasonBackendClosed, 502)
	})
	t.Run(sdk.ReasonBodyTooLarge, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonBodyTooLarge)
		a, err := f.do(f.client(false), "POST", "http", "big.example.com", "/", nil, strings.NewReader(strings.Repeat("b", 5000)))
		if err != nil || a.StatusCode != 413 {
			t.Fatalf("body over the limit: want 413, got %v %v", a, err)
		}
		want(t, "r-bl", sdk.ReasonBodyTooLarge, 413)
	})
	t.Run(sdk.ReasonClientClosed, func(t *testing.T) {
		f.subSkip(t, "access_line_reasons/"+sdk.ReasonClientClosed)
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://leaves.example.com/", nil)
		if resp, err := f.client(false).Do(req); err == nil {
			resp.Body.Close()
			t.Fatalf("the slow backend answered")
		}
		l := f.waitLines(t, "r-cc", 1, anyLine)[0]
		if l.Status != 499 || l.Reason != sdk.ReasonClientClosed {
			t.Errorf("visitor that left: status %d reason %q, want 499 and %q", l.Status, l.Reason, sdk.ReasonClientClosed)
		}
	})
	t.Run("no_reason_for_answers_the_proxy_did_not_make", func(t *testing.T) {
		if a := f.get("http", "own.example.com", "/", nil); a.StatusCode != 502 {
			t.Fatalf("the backend's own 502: got %d", a.StatusCode)
		}
		if a := f.get("http", "ok.example.com", "/", nil); a.StatusCode != 200 {
			t.Fatalf("ok: got %d", a.StatusCode)
		}
		for _, id := range []string{"r-own", "r-ok"} {
			if l := one(id); l.Reason != "" {
				t.Errorf("%s: reason %q for an answer the application made", id, l.Reason)
			}
		}
	})
}

// garbledBackend answers every request with a header line that has no colon:
// not an HTTP answer, so the proxy must make its own 502.
func garbledBackend(t *testing.T) *backend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sdktest: listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				buf := make([]byte, 4096)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nthis header has no colon\r\nContent-Length: 3\r\n\r\nok\n"))
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return &backend{name: "garbled", addr: ln.Addr().String(), ln: ln}
}

// closingBackend accepts connections and closes them without a byte.
func closingBackend(t *testing.T) *backend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sdktest: listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return &backend{name: "closer", addr: ln.Addr().String(), ln: ln}
}

// caseAccessModes: a route in mode off sends no request line, one in mode
// errors only those with status 400 and above or a reason, and the counters
// of all three are exact.
func caseAccessModes(t *testing.T, f *pfx) {
	b := statusBackend(t, "app")
	off, errs, all := rt("r-off", "off.example.com", "/", b), rt("r-err", "err.example.com", "/", b), rt("r-all", "all.example.com", "/", b)
	off.Access, errs.Access, all.Access = sdk.AccessOff, sdk.AccessErrors, sdk.AccessAll
	f.apply(f.table(nil, off, errs, all))
	codes := []int{200, 404, 500, 200}
	const rounds = 3
	var wg sync.WaitGroup
	for _, host := range []string{"off.example.com", "err.example.com", "all.example.com"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds*len(codes); i++ {
				f.get("http", host, fmt.Sprintf("/s/%d", codes[i%len(codes)]), nil)
			}
		}()
	}
	wg.Wait()
	const total = rounds * 4
	for _, id := range []string{"r-off", "r-err", "r-all"} {
		// On a timeout the message says what did arrive: a count short of 12
		// with lines_lost above zero is a line the proxy could not hand over.
		var rc sdk.RouteCounters
		var ok bool
		deadline := time.Now().Add(20 * time.Second)
		for {
			rc, ok = f.core.RouteCounters(id)
			if ok && sumOf(rc.Status) >= total {
				break
			}
			if time.Now().After(deadline) {
				p, _ := f.core.ProxyCounters()
				t.Fatalf("timed out after 20s waiting for the counters of %s: %d of %d counted (sent: %v); proxy_requests %d, lines_read %d, lines_lost %d, lines_dropped %d",
					id, sumOf(rc.Status), total, ok, p.ProxyRequests, p.LinesRead, p.LinesLost, p.LinesDropped)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	time.Sleep(2500 * time.Millisecond) // two flushes more: no late line
	lines := func(id string) (n, bad int) {
		for _, l := range f.core.ProxyLines(id) {
			if l.Method == "" {
				continue
			}
			n++
			if l.Status < 400 && l.Reason == "" {
				bad++
			}
		}
		return
	}
	if n, _ := lines("r-off"); n != 0 {
		t.Errorf("mode off sent %d request lines", n)
	}
	if n, bad := lines("r-err"); n != rounds*2 || bad != 0 {
		t.Errorf("mode errors sent %d lines (%d of them without an error), want %d", n, bad, rounds*2)
	}
	if n, _ := lines("r-all"); n != total {
		t.Errorf("mode all sent %d lines, want %d", n, total)
	}
	for _, id := range []string{"r-off", "r-err", "r-all"} {
		rc, _ := f.core.RouteCounters(id)
		if sumOf(rc.Status) != total || rc.Status[1] != rounds*2 || rc.Status[3] != rounds || rc.Status[4] != rounds || rc.LinesSkipped != 0 {
			t.Errorf("%s: counters %v skipped %d, want %d requests: %d 2xx, %d 4xx, %d 5xx and none skipped",
				id, rc.Status, rc.LinesSkipped, total, rounds*2, rounds, rounds)
		}
	}
	if v := f.core.CounterViolations(); len(v) != 0 {
		t.Errorf("counter lines broke the rules: %v", v)
	}
}

// caseAccessTLSAndHostile: the line of a request over HTTPS (HTTP/1.1 and
// HTTP/2) holds the same fields as one over HTTP, and bytes that must not
// reach a store (a control byte, an invalid UTF-8 byte, a bidi override) leave
// one clean line, or none when the proxy refuses the request.
func caseAccessTLSAndHostile(t *testing.T, f *pfx) {
	b := statusBackend(t, "app")
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-t", "app.example.com", "/", b)))
	byPath := func(p string) func(sdk.ProxyLine) bool { return func(l sdk.ProxyLine) bool { return l.Path == p } }

	for _, c := range []struct {
		name string
		h2   bool
	}{{"https_h1", false}, {"https_h2", true}} {
		t.Run(c.name, func(t *testing.T) {
			path := "/tls/" + c.name
			ua := "ua-" + c.name
			a, err := f.do(f.client(c.h2), "GET", "https", "app.example.com", path+"?canary=CANARYT1", http.Header{
				"User-Agent": {ua},
				"Referer":    {"https://ref-" + c.name + ".example.com/p/CANARYT2?x=1"},
			}, nil)
			if err != nil || a.StatusCode != 200 {
				t.Fatalf("request: %v %v", a, err)
			}
			if c.h2 && a.ProtoMajor != 2 {
				t.Skipf("answered over HTTP/%d", a.ProtoMajor)
			}
			l := f.waitLines(t, "r-t", 1, byPath(path))[0]
			if l.Status != 200 || l.Method != "GET" || l.Host != "app.example.com" || l.UserAgent != ua ||
				l.Referer != "https://ref-"+c.name+".example.com" || l.Client != "127.0.0.1" || l.Backend != b.addr {
				t.Errorf("line %+v", l)
			}
		})
	}

	t.Run("hostile_bytes", func(t *testing.T) {
		send := func(path, ua string) int {
			st, _ := f.raw(true, "app.example.com", "GET "+path+" HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: "+ua+
				"\r\nReferer: https://u:p@h/\r\nConnection: close\r\n\r\n")
			return st
		}
		// bytes 0x80 and above pass the proxies: the adapter removes the invalid one and the override
		if st := send("/hostile/high", "ua-\xff-‮-end"); st != 200 {
			t.Fatalf("a user agent with high bytes was answered %d, want 200", st)
		}
		l := f.waitLines(t, "r-t", 1, byPath("/hostile/high"))[0]
		if l.UserAgent != "ua---end" {
			t.Errorf("user agent %q, want %q", l.UserAgent, "ua---end")
		}
		// the adapter's rule: user information in a referer gives none
		if l.Referer != "" {
			t.Errorf("referer %q for https://u:p@h/, want none", l.Referer)
		}
		// A control byte: the proxy may refuse the request or pass it on (and the
		// backend may refuse it in turn), so the status is whatever it is. At most
		// one line stands for the request; a line has the true status and no
		// control byte, escape or raw high byte in any field.
		st := send("/hostile/c0", "ua-\x01-end")
		time.Sleep(1500 * time.Millisecond)
		var c0 []sdk.ProxyLine
		for _, x := range f.core.ProxyLines("r-t") {
			if x.Method != "" && x.Path == "/hostile/c0" {
				c0 = append(c0, x)
			}
		}
		if len(c0) > 1 {
			t.Errorf("control byte: %d lines for one request: %+v", len(c0), c0)
		}
		for _, x := range c0 {
			if st > 0 && x.Status != st {
				t.Errorf("control byte: answered %d, the line says %d: %+v", st, x.Status, x)
			}
			if x.Referer != "" {
				t.Errorf("control byte: referer %q for https://u:p@h/, want none", x.Referer)
			}
			for name, v := range map[string]string{"id": x.ID, "method": x.Method, "host": x.Host, "path": x.Path, "client": x.Client,
				"backend": x.Backend, "request id": x.RequestID, "reason": x.Reason, "user agent": x.UserAgent, "referer": x.Referer} {
				if !cleanText(v) {
					t.Errorf("control byte: field %s is not clean text: %q", name, v)
				}
			}
		}
		// the stream goes on: the next request still has its line
		if st := send("/hostile/after", "ua-after"); st != 200 {
			t.Fatalf("a request after the control byte was answered %d, want 200", st)
		}
		if after := f.waitLines(t, "r-t", 1, byPath("/hostile/after"))[0]; after.UserAgent != "ua-after" {
			t.Errorf("user agent %q after the control byte, want %q", after.UserAgent, "ua-after")
		}
		// exactly one line for the high-byte request
		n := 0
		for _, x := range f.core.ProxyLines("r-t") {
			if x.Method != "" && x.Path == "/hostile/high" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%d lines for one hostile request", n)
		}
	})

	all, _ := json.Marshal(f.core.ProxyLines(""))
	for _, c := range []string{"CANARYT1", "CANARYT2", "canary="} {
		if strings.Contains(string(all), c) {
			t.Errorf("%q reached a request line", c)
		}
	}
}

// cleanText is true for text of printable ASCII only: no control byte, no DEL,
// no byte of 0x80 and above and no backslash (the start of an escape sequence).
// The fields of these cases (names, addresses, ids, the hostile user agent
// after cleaning) are ASCII.
func cleanText(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f || c == '\\' {
			return false
		}
	}
	return true
}
