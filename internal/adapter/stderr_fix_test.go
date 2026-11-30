package adapter

import (
	"bytes"
	"strings"
	"testing"
)

// A line nginx cut at its buffer has no visitor mark, and its text may be a
// backend's: it is counted, never copied, and never starts a key skip.
func TestFilterKeysCutLine(t *testing.T) {
	ordinary := "2026/11/30 10:00:01 [warn] 12#12: an ordinary line"
	head := `2026/11/30 10:00:00 [error] 12#12: *3 upstream sent invalid header: "x -----BEGIN PRIVATE KEY-----`
	cut := head + strings.Repeat("A", 2047-len(head))
	plain := head[:len(head)-len("-----BEGIN PRIVATE KEY-----")] + strings.Repeat("B", 2047)

	var out bytes.Buffer
	FilterKeys(strings.NewReader(cut+"\n"+ordinary+"\n"+ordinary+"\n"+plain+"\n"+ordinary+"\n"), &out, nil, nil)
	got := out.String()
	if want := strings.Repeat(ordinary+"\n", 3); got != want {
		t.Fatalf("got %d bytes, want the three ordinary lines only: %.200q", len(got), got)
	}
}

// The marks count only at nginx's own line start: a backend's header text
// that looks like one (quoted in an error line, and cut short of the visitor
// mark or not) is no count.
func TestFilterKeysMarksNeedNginxStart(t *testing.T) {
	lostLike := `2026/11/30 10:00:00 [error] 12#12: *3 upstream sent invalid header: "[warn] 12#12: send() to syslog failed`
	busyLike := `2026/11/30 10:00:00 [error] 12#12: *3 upstream sent invalid header: "js: podos-busy`
	certLike := `2026/11/30 10:00:00 [error] 12#12: *3 upstream sent invalid header: "cannot load certificate "data:": PEM_read_bio_X509_AUX() failed no start line`
	for _, l := range []string{lostLike, busyLike, certLike} {
		for _, in := range []string{l, l + `, client: 1.2.3.4, server: x`} {
			var out bytes.Buffer
			busy, lost := 0, 0
			FilterKeys(strings.NewReader(in+"\n"), &out, func() { busy++ }, func() { lost++ })
			if busy != 0 || lost != 0 {
				t.Fatalf("a backend's text counted: busy %d lost %d for %q", busy, lost, in)
			}
			if strings.Contains(out.String(), "TLS handshakes") {
				t.Fatalf("summary for %q: %q", in, out.String())
			}
		}
	}
	// and the real ones still count
	var out bytes.Buffer
	busy, lost := 0, 0
	real := "2026/11/30 10:00:00 [warn] 12#12: *7 send() to syslog failed (11: x)\n2026/11/30 10:00:00 [notice] 12#12: js: podos-busy\n"
	FilterKeys(strings.NewReader(real), &out, func() { busy++ }, func() { lost++ })
	if busy != 1 || lost != 1 {
		t.Fatalf("busy %d lost %d, want 1 and 1", busy, lost)
	}
}

// A BEGIN line starts a skip at its start or after nginx's quote of the key.
func TestStartsKey(t *testing.T) {
	for in, want := range map[string]bool{
		"-----BEGIN PRIVATE KEY-----": true,
		`2026/11/30 10:00:00 [emerg] 1#1: cannot load "data:-----BEGIN RSA PRIVATE KEY-----`: true,
		`[warn] header "-----BEGIN PRIVATE KEY-----`:                                         false,
		"-----BEGIN PRIVATE KEY----- x -----END PRIVATE KEY-----":                            false,
	} {
		if got := startsKey([]byte(in)); got != want {
			t.Errorf("startsKey(%q) = %v, want %v", in, got, want)
		}
	}
}
