package main

import (
	"bytes"
	"strings"
	"testing"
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
		"2026/01/01 [warn] two",
		"",
	}, "\n")
	var out bytes.Buffer
	calls := 0
	filterKeys(strings.NewReader(in), &out, func() { calls++ })
	if calls != 1 {
		t.Fatalf("busy called %d times, want 1", calls)
	}
	if got, want := out.String(), "2026/01/01 [warn] one\n2026/01/01 [warn] two\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// An overlong line does not stop the filter.
	out.Reset()
	filterKeys(strings.NewReader(strings.Repeat("x", 300<<10)+"\nafter\n"), &out, nil)
	if !strings.Contains(out.String(), "after\n") {
		t.Fatalf("nothing after the long line: %d bytes", out.Len())
	}
}
