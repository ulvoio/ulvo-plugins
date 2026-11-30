package adapter

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFilterKeys(t *testing.T) {
	in := strings.Join([]string{
		"2026/01/01 [warn] one",
		"-----BEGIN PRIVATE KEY-----",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
		"abcdef",
		"-----END PRIVATE KEY-----",
		"2026/01/01 [emerg] cannot load -----BEGIN EC PRIVATE KEY----- x -----END EC PRIVATE KEY-----",
		"2026/01/01 10:00:00 [warn] 12#12: *5 js: podos-busy, client: 1.2.3.4",
		`2026/01/01 10:00:00 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE) while SSL handshaking, client: 127.0.0.1, server: 127.0.0.1:443`,
		`2026/01/01 10:00:00 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: another reason)`,
		"2026/01/01 [warn] two",
		"",
	}, "\n")
	var out bytes.Buffer
	calls := 0
	FilterKeys(strings.NewReader(in), &out, func() { calls++ }, nil)
	if calls != 1 {
		t.Fatalf("busy called %d times, want 1", calls)
	}
	if got, want := out.String(), "2026/01/01 [warn] one\n"+`2026/01/01 10:00:00 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: another reason)`+"\n2026/01/01 [warn] two\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// An overlong line does not stop the filter.
	out.Reset()
	FilterKeys(strings.NewReader(strings.Repeat("x", 300<<10)+"\nafter\n"), &out, nil, nil)
	if !strings.Contains(out.String(), "after\n") {
		t.Fatalf("nothing after the long line: %d bytes", out.Len())
	}
}

// lockedBuf is a buffer the ticker and the test may use together.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var lostSummary = regexp.MustCompile(`(?m)^(\d+) request log lines lost in the last minute`)

// summed adds up the counts of the summary lines in out.
func summed(out string) (n int) {
	for _, m := range lostSummary.FindAllStringSubmatch(out, -1) {
		v, _ := strconv.Atoi(m[1])
		n += v
	}
	return
}

func shortSummary(t *testing.T) {
	old := summaryEvery
	summaryEvery = 50 * time.Millisecond
	t.Cleanup(func() { summaryEvery = old })
}

func TestFilterKeysNoCertSummary(t *testing.T) {
	shortSummary(t)
	line := `2026/01/01 10:00:00 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line)` + "\n"
	pr, pw := io.Pipe()
	var out lockedBuf
	fin := make(chan struct{})
	go func() { FilterKeys(pr, &out, nil, nil); close(fin) }()
	_, _ = io.WriteString(pw, line+line+line)
	waitFor(t, "the summary", func() bool {
		return strings.Contains(out.String(), "3 TLS handshakes for a name without a certificate in the last minute\n")
	})
	pw.Close()
	<-fin
}

// nginx's warning for a lost log line is counted, not copied; the summary
// comes on time, after a single line, with no later line to bring it. A line
// that only repeats the words (a client's URL in an error line) is no warning.
func TestFilterKeysCountsLostLines(t *testing.T) {
	shortSummary(t)
	warn := "2026/11/30 10:00:00 [warn] 12#12: send() to syslog failed (11: Resource temporarily unavailable)\n"
	warnReq := "2026/11/30 10:00:00 [warn] 12#12: *7 send() to syslog failed (11: Resource temporarily unavailable), client: 1.2.3.4, request: \"GET /secret?token=x HTTP/1.1\"\n"
	forged := `2026/11/30 10:00:00 [error] 12#12: *8 open() failed, client: 1.2.3.4, request: "GET /[warn] send() to syslog failed HTTP/1.1"` + "\n"
	pr, pw := io.Pipe()
	var out lockedBuf
	var lmu sync.Mutex
	lost := 0
	fin := make(chan struct{})
	go func() {
		FilterKeys(pr, &out, nil, func() { lmu.Lock(); lost++; lmu.Unlock() })
		close(fin)
	}()
	_, _ = io.WriteString(pw, warn)
	waitFor(t, "the summary of one line", func() bool {
		return strings.Contains(out.String(), "1 request log lines lost in the last minute")
	})
	_, _ = io.WriteString(pw, warnReq+forged+warn)
	waitFor(t, "the summaries to add up to 3", func() bool { return summed(out.String()) == 3 })
	// nothing grew: no more summaries
	time.Sleep(200 * time.Millisecond)
	pw.Close()
	<-fin // the reader and its ticker are gone
	got := out.String()
	lmu.Lock()
	n := lost
	lmu.Unlock()
	if n != 3 {
		t.Fatalf("lost counted %d times, want 3", n)
	}
	if strings.Contains(got, "secret") {
		t.Fatalf("a lost-line warning was copied: %q", got)
	}
	// S13: the forged line is a visitor line: not copied, counted as a single request
	if strings.Contains(got, forged) || !strings.Contains(got, "1 proxy log lines about single requests were not kept") || summed(got) != 3 || strings.Count(got, "lost in the last minute") < 2 {
		t.Fatalf("got %q", got)
	}
}
