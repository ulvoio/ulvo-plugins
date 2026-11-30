package adapter

import (
	"bytes"
	"strings"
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
		"2026/01/01 [warn] 12#12: *5 js: podos-busy, client: 1.2.3.4",
		`2026/01/01 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE) while SSL handshaking, client: 127.0.0.1, server: 127.0.0.1:443`,
		`2026/01/01 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: another reason)`,
		"2026/01/01 [warn] two",
		"",
	}, "\n")
	var out bytes.Buffer
	calls := 0
	FilterKeys(strings.NewReader(in), &out, func() { calls++ })
	if calls != 1 {
		t.Fatalf("busy called %d times, want 1", calls)
	}
	if got, want := out.String(), "2026/01/01 [warn] one\n"+`2026/01/01 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: another reason)`+"\n2026/01/01 [warn] two\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// An overlong line does not stop the filter.
	out.Reset()
	FilterKeys(strings.NewReader(strings.Repeat("x", 300<<10)+"\nafter\n"), &out, nil)
	if !strings.Contains(out.String(), "after\n") {
		t.Fatalf("nothing after the long line: %d bytes", out.Len())
	}
}

func TestFilterKeysNoCertSummary(t *testing.T) {
	line := `2026/01/01 [error] 7#7: *9 cannot load certificate "data:": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line)` + "\n"
	// Each matching line reads the clock once and it moves 40 s per read: the
	// third line is the first one after the minute.
	calls := 0
	old := now
	now = func() time.Time { calls++; return time.Unix(1000, 0).Add(time.Duration(calls-1) * 40 * time.Second) }
	defer func() { now = old }()
	var out bytes.Buffer
	FilterKeys(strings.NewReader(line+line+line), &out, nil)
	if got, want := out.String(), "3 TLS handshakes for a name without a certificate in the last minute\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
