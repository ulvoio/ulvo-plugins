package adapter

import (
	"bytes"
	"strings"
	"testing"
)

const keyCutNotice = "an unterminated private key block was cut\n"

// The key filter is never latched by text a visitor chose, and a key skip is
// bounded.
func TestFilterKeysVisitorText(t *testing.T) {
	attack := `2026/11/30 10:00:00 [error] 12#12: *3 client intended to send too large body: 9999 bytes, client: 1.2.3.4, server: x, request: "POST /p HTTP/1.1", host: "h", referrer: "PRIVATE KEY"`
	attackHost := `2026/11/30 10:00:00 [error] 12#12: *4 open() failed, client: 1.2.3.4, server: x, request: "GET /PRIVATE KEY HTTP/1.1", host: "PRIVATE KEY"`
	fakeBegin := `2026/11/30 10:00:00 [error] 12#12: *5 open() failed, client: 1.2.3.4, server: x, request: "GET /-----BEGIN PRIVATE KEY----- HTTP/1.1", host: "h"`
	lostWarn := "2026/11/30 10:00:00 [warn] 12#12: *7 send() to syslog failed (11: Resource temporarily unavailable), client: 1.2.3.4, request: \"GET /x HTTP/1.1\""
	busyLine := "2026/11/30 10:00:00 [warn] 12#12: *8 js: podos-busy, client: 1.2.3.4, server: x, request: \"GET / HTTP/1.1\""
	forgedBusy := `2026/11/30 10:00:00 [error] 12#12: *9 open() failed, client: 1.2.3.4, request: "GET /js: podos-busy HTTP/1.1"`
	ordinary := "2026/11/30 10:00:01 [warn] 12#12: an ordinary line"
	body := strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n", 150) // below the bound

	cases := []struct {
		name       string
		in         string
		want       string
		busy, lost int
	}{
		{"attack lines do not latch", strings.Join([]string{attack, attackHost, ordinary, lostWarn, busyLine}, "\n"),
			ordinary + "\n", 1, 1},
		{"visitor BEGIN does not start a skip", strings.Join([]string{fakeBegin, ordinary, lostWarn, busyLine}, "\n"),
			ordinary + "\n", 1, 1},
		{"visitor text cannot forge a busy mark", forgedBusy + "\n" + ordinary,
			ordinary + "\n", 0, 0}, // S13: a visitor line is never copied, only counted
		{"a real key is swallowed", strings.Join([]string{"-----BEGIN RSA PRIVATE KEY-----", "abc", "def", "-----END RSA PRIVATE KEY-----", ordinary, lostWarn}, "\n"),
			ordinary + "\n", 0, 1},
		{"a long real key below the bound", "-----BEGIN PRIVATE KEY-----\n" + body + "-----END PRIVATE KEY-----\n" + ordinary,
			ordinary + "\n", 0, 0},
		{"a one-line mention is one line", "cannot load PRIVATE KEY here\n" + ordinary + "\n" + lostWarn,
			ordinary + "\n", 0, 1},
		{"an unterminated BEGIN is cut", "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("SECRETBODY\n", 200) + ordinary + "\n" + lostWarn,
			keyCutNotice + ordinary + "\n", 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			busy, lost := 0, 0
			FilterKeys(strings.NewReader(c.in+"\n"), &out, func() { busy++ }, func() { lost++ })
			if busy != c.busy || lost != c.lost {
				t.Fatalf("busy %d lost %d, want %d and %d", busy, lost, c.busy, c.lost)
			}
			if got := out.String(); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

// FuzzFilterKeys: an input never panics, and a line after an unterminated
// BEGIN and 250 lines is always written.
func FuzzFilterKeys(f *testing.F) {
	f.Add([]byte(`[error] 1#1: *3 too large, client: 1.2.3.4, server: x, request: "GET /p HTTP/1.1", host: "h", referrer: "PRIVATE KEY"` + "\n"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		in := append(append([]byte{}, b...), '\n')
		in = append(in, []byte("-----BEGIN PRIVATE KEY-----\n")...)
		in = append(in, bytes.Repeat([]byte("x\n"), 250)...)
		in = append(in, []byte("tail-line\n")...)
		FilterKeys(bytes.NewReader(in), &out, nil, nil)
		if !bytes.HasSuffix(out.Bytes(), []byte("tail-line\n")) {
			t.Fatalf("skip not bounded: %q", out.String())
		}
	})
}
