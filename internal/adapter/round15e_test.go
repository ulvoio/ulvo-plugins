package adapter

import (
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/podos-org/podos-plugins/sdk"
)

func TestCutAndCleanText(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{
		{"abc", 5, "abc"},
		{"abcdef", 3, "abc"},
		{"aé", 2, "a"}, // never half a character
		{"a\x00b\x1bc\x7fd", 10, "abcd"},
		{"a b‮c⁦d\u0085e", 20, "abcde"},
		{"a\xffb", 5, "ab"},
		{"", 5, ""},
	} {
		if got := cleanText(c.in, c.n); got != c.want {
			t.Errorf("cleanText(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestCleanPath(t *testing.T) {
	long := "/" + strings.Repeat("é", 400)
	for _, c := range []struct{ in, want string }{
		{"/a/b", "/a/b"},
		{"/a/b?token=CANARY", "/a/b"},
		{"/a#frag", "/a"},
		{"?only=query", ""},
		{long, long[:512]}, // 1 + 255*2 = 511 bytes: the 256th é would pass 512
	} {
		got := cleanPath(c.in)
		if got != c.want && !(c.in == long && len(got) == 511 && utf8.ValidString(got)) {
			t.Errorf("cleanPath(%.20q) = %.20q (%d bytes), want %.20q", c.in, got, len(got), c.want)
		}
	}
	if got := cleanUserAgent(strings.Repeat("u", 1000)); len(got) != sdk.MaxUserAgentBytes {
		t.Errorf("user agent %d bytes", len(got))
	}
}

func TestReduceReferer(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://example.org/reset/TOKEN?x=1#y", "https://example.org"},
		{"HTTP://Example.org:8080/p", "http://Example.org:8080"},
		{"https://example.org", "https://example.org"},
		{"https://example.org?x=1", "https://example.org"},
		{"https://user:pw@example.org/", ""},
		{"https://exa mple.org/", ""},
		{"https://[::1]:80/x", "https://[::1]:80"},
		{"javascript:alert(1)", ""},
		{"ftp://example.org/", ""},
		{"//example.org/", ""},
		{"https://", ""},
		{"https:///path", ""},
		{"https://exämple.org/", ""},
		{"https://a.example\\@evil/", "https://a.example"},
		{"", ""},
	} {
		if got := reduceReferer(c.in); got != c.want {
			t.Errorf("reduceReferer(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// over the bound: empty, not a cut host that names another one
	if got := reduceReferer("https://" + strings.Repeat("a", 300)); got != "" {
		t.Errorf("long referer %q", got)
	}
	if got := reduceReferer("https://" + strings.Repeat("a", sdk.MaxRefererBytes-8)); len(got) != sdk.MaxRefererBytes {
		t.Errorf("referer at the bound: %d bytes", len(got))
	}
	for _, in := range []string{`https://user:secret\@h/`, "https://a:b/", "https://a:/", "https://[::1]x/", "https://[::1/", "https://a:80:x/"} {
		if got := reduceReferer(in); got != "" {
			t.Errorf("reduceReferer(%q) = %q, want empty", in, got)
		}
	}
	if got := reduceReferer("https://[::1]/"); got != "https://[::1]" {
		t.Errorf("ipv6 without port: %q", got)
	}
}

var refererShape = regexp.MustCompile(`^https?://[A-Za-z0-9._:\[\]%-]+$`)

func FuzzReduceReferer(f *testing.F) {
	for _, s := range []string{"https://a.b/c?d", "http://x@y/", "https://[::1]/", "", "https://\x00", "HTTPS://A\\B", "https://a.b#"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := reduceReferer(s)
		if got == "" {
			return
		}
		if len(got) > sdk.MaxRefererBytes || !refererShape.MatchString(got) {
			t.Fatalf("reduceReferer(%q) = %q", s, got)
		}
		if reduceReferer(got) != got {
			t.Fatalf("not idempotent: %q", got)
		}
	})
}

func TestCleanRequestID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f-]{1,36}$`)
	for _, in := range []string{"", "0123456789abcdef0123456789abcdef", "123e4567-e89b-12d3-a456-426614174000", "ABC", "abc def", "a\nb", strings.Repeat("a", 37), "x", `a","status":200`} {
		want := ""
		if re.MatchString(in) {
			want = in
		}
		if got := cleanRequestID(in); got != want {
			t.Errorf("cleanRequestID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClosedReasonAndHook(t *testing.T) {
	for _, r := range sdk.Reasons {
		if closedReason([]byte(r)) != r {
			t.Errorf("%s is not in the closed list", r)
		}
	}
	for _, bad := range []string{"", "other", "NO_BACKEND", "no_backend "} {
		if closedReason([]byte(bad)) != "" {
			t.Errorf("%q accepted", bad)
		}
	}
	var gotS int
	var gotF, gotB string
	hook := func(s int, f, b string) string { gotS, gotF, gotB = s, f, b; return "sH-made-up" }
	if got := reasonOf(hook, 504, nil, []byte("sH--"), "x:1"); got != "" || gotS != 504 || gotF != "sH--" || gotB != "x:1" {
		t.Errorf("hook answer outside the list kept: %q (%d %q %q)", got, gotS, gotF, gotB)
	}
	ok := func(int, string, string) string { return sdk.ReasonResponseTimeout }
	if got := reasonOf(ok, 504, nil, []byte("sH--"), "x:1"); got != sdk.ReasonResponseTimeout {
		t.Errorf("got %q", got)
	}
	if got := reasonOf(ok, 499, nil, nil, ""); got != sdk.ReasonClientClosed {
		t.Errorf("499: %q", got)
	}
	if got := reasonOf(ok, 502, []byte("connect_refused"), nil, ""); got != sdk.ReasonConnectRefused {
		t.Errorf("own reason first: %q", got)
	}
	if got := reasonOf(nil, 502, nil, []byte("SC--"), "x"); got != "" {
		t.Errorf("no hook, no reason: %q", got)
	}
}

func TestUpstreamMS(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "-": 0, "0.250": 250, "-1.0e-3": 0, "0.002, 0.010": 10, "0.5 : 1.5": 1500, "0.0004": 0, "abc": 0, "1.2e-1": 120} {
		if got := upstreamMS([]byte(in)); got != want {
			t.Errorf("upstreamMS(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestUnescapeJSON(t *testing.T) {
	for in, want := range map[string]string{
		`plain`:                "plain",
		`a\"b\\c\/d`:           `a"b\c/d`,
		`é\n\t`:                "é\n\t",
		`😀`:                    "😀",
		`cut\`:                 "cut",
		`cut\u00`:              "cut",
		`a\u0001b`:             "a\x01b",
		"raw\xffbytes":         "raw\xffbytes",
		`","status":200,"x":"`: `","status":200,"x":"`,
	} {
		if got := unescapeJSON([]byte(in)); got != want {
			t.Errorf("unescapeJSON(%q) = %q, want %q", in, got, want)
		}
	}
}

// S1: a hostile user agent, escaped by the proxy, is one string of one key.
func TestHostileUserAgentLeavesOneLineWithTheTrueStatus(t *testing.T) {
	r := testReporter()
	ua := `evil","s":200,"id":"r-9","p":"/x"}` + "\n" + `{"id":"r-1","s":200}\`
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(ua)
	r.add([]byte(`{"id":"r-1","s":404,"d":0.1,"i":1,"o":2,"b":"s1","n":"","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","u":"-","ua":"` + esc + `","rf":"-","p":"/p","z":"1"}`))
	if len(r.pend) != 1 || r.pend[0].Status != 404 || r.pend[0].ID != "r-1" || r.pend[0].Path != "/p" || r.pend[0].Referer != "" {
		t.Fatalf("pending %+v", r.pend)
	}
	if got := r.pend[0].UserAgent; !strings.HasPrefix(got, `evil","s":200`) || len(got) > sdk.MaxUserAgentBytes || strings.ContainsRune(got, '\n') {
		t.Fatalf("user agent %q", got)
	}
}

func TestAddFieldsAndDashes(t *testing.T) {
	r := testReporter()
	r.add([]byte(`{"id":"r-1","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1700000000.5,"m":"GET","h":"a.example","c":"1.2.3.4","r":"0123-abc","u":"0.0123","ua":"UA/1","rf":"https://ref.example/reset/TOKEN?q=CANARY","p":"/x?q=CANARY"}`))
	r.add([]byte(`{"id":"r-1","s":200,"d":0.1,"i":1,"o":2,"b":"s1","f":"----","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"x","u":-1.0e-3,"ua":"-","rf":"-","p":"-"}`))
	a, b := r.pend[0], r.pend[1]
	if a.Time.Unix() != 1700000000 || a.RequestID != "0123-abc" || a.UpstreamMS != 12 || a.UserAgent != "UA/1" || a.Referer != "https://ref.example" || a.Path != "/x" {
		t.Errorf("line %+v", a)
	}
	if b.UserAgent != "" || b.Referer != "" || b.Path != "" || b.UpstreamMS != 0 || b.RequestID != "" {
		t.Errorf("a lone dash is absent: %+v", b)
	}
}

// S24: a line of the buffer's size, with a path that does not end, is sent
// cut; a line over the buffer is cut by the read, counted and sent too.
func TestLongLineIsCountedAndSentWithACutPath(t *testing.T) {
	r := testReporter()
	head := `{"id":"r-1","s":200,"d":0.1,"i":1,"o":2,"b":"s1","n":"","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","u":"0.1","ua":"u","rf":"","p":"/`
	r.add([]byte((head + strings.Repeat("x", 20000))[:sdk.LogLineBytes]))
	if len(r.pend) != 1 || len(r.pend[0].Path) != sdk.MaxPathBytes || r.pend[0].Client != "1.2.3.4" || r.pend[0].UserAgent != "u" || r.pend[0].RequestID != "abc" {
		t.Fatalf("pending %+v", r.pend)
	}
	if r.meter.routes["r-1"].status[1] != 1 || r.drop != 0 {
		t.Fatalf("counted %v, dropped %d", r.meter.routes["r-1"].status, r.drop)
	}
}

func TestAccessModes(t *testing.T) {
	m, _ := newTestMeter(nil)
	off, errs, all := route1("off", "s1"), route1("err", "s1"), route1("all", "s1")
	off.Access, errs.Access = sdk.AccessOff, sdk.AccessErrors
	m.SetTable(tableOf(off, errs, all))
	sent := map[string]int{}
	for _, id := range []string{"off", "err", "all"} {
		for _, p := range []Prefix{
			{ID: id, Status: 200, Backend: "s1"},
			{ID: id, Status: 404, Backend: "s1"},
			{ID: id, Status: 200, Backend: "s1", Reason: sdk.ReasonClientClosed},
			{ID: id, Status: 502, Backend: "s1"},
		} {
			if m.Observe(p) {
				sent[id]++
			}
		}
	}
	if sent["off"] != 0 || sent["err"] != 3 || sent["all"] != 4 {
		t.Errorf("lines sent %v, want off 0, errors 3, all 4", sent)
	}
	cs, _, _ := m.Flush()
	for _, c := range cs {
		if sumU([5]uint64(c.Counters.Status)) != 4 || c.Counters.LinesSkipped != 0 {
			t.Errorf("route %s: counters %+v must not depend on the mode", c.ID, c.Counters)
		}
	}
	if len(cs) != 3 {
		t.Errorf("%d counter lines", len(cs))
	}
}

func TestPendingBoundedByBytesAndCounted(t *testing.T) {
	r := testReporter()
	t0 := time.Unix(1000, 0)
	r.meter.now = func() time.Time { t0 = t0.Add(10 * time.Millisecond); return t0 }
	// twelve routes: each has its share (maxRouteBytes), together they pass the bound
	var routes []sdk.ProxyRoute
	var lines [][]byte
	for i := 0; i < 12; i++ {
		id := "r-" + strconv.Itoa(i)
		routes = append(routes, route1(id, "s1"))
		lines = append(lines, []byte(`{"id":"`+id+`","s":200,"d":0.1,"i":1,"o":2,"b":"s1","t":1.5,"m":"GET","h":"a","c":"1.2.3.4","r":"abc","ua":"`+strings.Repeat("u", 250)+`","p":"/`+strings.Repeat("p", 500)+`"}`))
	}
	r.meter.SetTable(tableOf(routes...))
	for i := 0; i < 20000; i++ {
		r.add(lines[i%12])
	}
	if r.pendBytes > maxPendingBytes || r.pendBytes < maxPendingBytes-2000 {
		t.Fatalf("pending bytes %d", r.pendBytes)
	}
	if r.drop == 0 || uint64(r.drop) != r.meter.dropped || uint64(len(r.pend))+r.meter.dropped != 20000 {
		t.Fatalf("%d pending, dropped %d (meter %d)", len(r.pend), r.drop, r.meter.dropped)
	}
	_, proxy, ok := r.meter.Flush()
	if !ok || proxy.Proxy.LinesDropped != r.meter.dropped {
		t.Fatalf("proxy line %+v", proxy.Proxy)
	}
	r.take()
	if r.pendBytes != 0 {
		t.Fatal("take must empty the byte count")
	}
}

func TestBatchOf(t *testing.T) {
	big := sdk.ProxyLine{ID: "r", Path: strings.Repeat("p", 30000)}
	small := sdk.ProxyLine{ID: "r"}
	var lines []sdk.ProxyLine
	for i := 0; i < 3; i++ { // totals: not counted by bytes
		lines = append(lines, sdk.ProxyLine{ID: "r", Counters: &sdk.RouteCounters{}})
	}
	for i := 0; i < 100; i++ {
		lines = append(lines, big)
	}
	k := batchOf(lines, 3)
	if want := 3 + batchBytes/lineSize(&big) + 1; k != want && k != want-1 {
		t.Fatalf("batch of %d, want about %d", k, want)
	}
	if k = batchOf(append(lines[:0:0], small, small, small), 0); k != 3 {
		t.Fatalf("small lines: %d", k)
	}
	many := make([]sdk.ProxyLine, 700)
	if k = batchOf(many, 0); k != batchLines {
		t.Fatalf("700 lines: %d", k)
	}
	if k = batchOf([]sdk.ProxyLine{{Path: strings.Repeat("p", 2<<20)}}, 0); k != 1 {
		t.Fatalf("one huge line must still go: %d", k)
	}
}

// S13: visitor text never reaches the log nor sets the key skip; the lost and
// busy marks in the head still count.
func TestFilterKeysDropsEveryClientLine(t *testing.T) {
	shortSummary(t)
	in := strings.Join([]string{
		`2026/11/30 10:00:00 [error] 12#12: *1 client intended to send too large body: 5000 bytes, client: 203.0.113.9, server: _, request: "POST /x?q=CANARY HTTP/1.1", host: "a.example", referrer: "PRIVATE KEY"`,
		`2026/11/30 10:00:00 [info] 12#12: *2 something, client: 203.0.113.9, server: _`,
		`2026/11/30 10:00:01 [warn] 12#12: an ordinary line`,
		`2026/11/30 10:00:02 [warn] 12#12: *3 send() to syslog failed (11: x), client: 203.0.113.9, server: _, request: "GET / HTTP/1.1"`,
		`2026/11/30 10:00:03 [notice] 12#12: js: podos-busy, client: 203.0.113.9, server: _`,
		`2026/11/30 10:00:04 [error] 12#12: *4 x, host: "CANARY.example"`,
	}, "\n") + "\n"
	var out lockedBuf
	busy, lost := 0, 0
	FilterKeys(strings.NewReader(in), &out, func() { busy++ }, func() { lost++ })
	if busy != 1 || lost != 1 {
		t.Fatalf("busy %d lost %d", busy, lost)
	}
	got := out.String()
	for _, bad := range []string{"CANARY", "203.0.113.9", "PRIVATE KEY"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q reached the log: %q", bad, got)
		}
	}
	if !strings.Contains(got, "an ordinary line") {
		t.Fatalf("ordinary line lost: %q", got)
	}
}

func TestFilterKeysSingleRequestSummary(t *testing.T) {
	shortSummary(t)
	pr, pw := io.Pipe()
	var out lockedBuf
	fin := make(chan struct{})
	go func() { FilterKeys(pr, &out, nil, nil); close(fin) }()
	_, _ = pw.Write([]byte("2026/11/30 10:00:00 [error] 12#12: *1 x, client: 1.2.3.4, server: _, request: \"GET / HTTP/1.1\"\n"))
	waitFor(t, "the summary", func() bool {
		return strings.Contains(out.String(), "1 proxy log lines about single requests were not kept in the last minute")
	})
	pw.Close()
	<-fin
}
