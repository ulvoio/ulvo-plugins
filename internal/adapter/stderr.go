package adapter

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"regexp"
	"sync"
	"time"
)

var keyMark = []byte("PRIVATE KEY")

// clientMark starts the part of an nginx error line that quotes the visitor.
// (HAProxy writes its access logs to the log socket, not to stderr, and its
// stderr lines carry no client address in this configuration.)
var clientMark = []byte(", client: ")

// maxKeyLines bounds a key skip: a BEGIN line without its END cuts off after
// this many lines.
const maxKeyLines = 200

var (
	keyBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	keyEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

func isKeyBegin(line []byte) bool { return keyBeginRe.Match(bytes.TrimSpace(line)) }
func isKeyEnd(line []byte) bool   { return keyEndRe.Match(bytes.TrimSpace(line)) }

// busyMark is what route.js logs when a route's in-flight count goes from 0 to
// 1: the adapter polls the counters only after it (or after a request line).
var busyMark = []byte("js: podos-busy")

// A handshake for a name without a certificate (or while the table is empty)
// is refused by nginx because the certificate variable is empty; nginx logs
// that at error level, once per handshake, and a scanner can fill the log with
// it. The refusal is right and stays; the line is not copied.
var (
	noCertMark  = []byte(`cannot load certificate "data:": PEM_read_bio_X509_AUX() failed`)
	noStartMark = []byte("no start line")
)

// nginx writes one warning for each log line it could not send to the syslog
// socket (the queue was full), with the client and the request line. The line
// is counted (the count is the proxy's lines_lost) and not copied: one summary
// a minute stands for them.
var lostMark = []byte("send() to syslog failed")

// isLost tells nginx's warning from a line that only repeats the words (a
// client chooses the text of a request line): the warning has the mark right
// after "[warn] pid#tid: ", before any ", client: ".
func isLost(line []byte) bool {
	i := bytes.Index(line, lostMark)
	if i < 0 {
		return false
	}
	head := line[:i]
	return bytes.Contains(head, []byte("[warn] ")) && !bytes.Contains(head, []byte("client:")) && !bytes.Contains(head, []byte("request:"))
}

// summaryEvery is how often the summaries are written, when a count grew
// since the last one (a test shortens it).
var summaryEvery = time.Minute

// FilterKeys copies nginx's diagnostics to w, except every line that names a
// private key and, after a BEGIN line, everything up to the matching END line:
// nginx prints the text of a key it cannot load. A busy mark is not copied: it
// calls busy (which may be nil). The line of a handshake without a certificate
// is not copied either. The warning for a lost log line is not copied: it
// calls lost (which may be nil) and a summary line is written once a minute at
// most, whenever a count grew since the last one, also after a single line and
// also when no later line comes. A line too long for the buffer is dropped,
// never passed on.
func FilterKeys(r io.Reader, w io.Writer, busy, lost func()) {
	skipping, skipped := false, 0
	var mu sync.Mutex // guards w and the two counts: the ticker writes too
	dropped, lostN := 0, 0
	write := func(b []byte) {
		mu.Lock()
		_, _ = w.Write(b)
		mu.Unlock()
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tk := time.NewTicker(summaryEvery)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				mu.Lock()
				if dropped > 0 {
					_, _ = fmt.Fprintf(w, "%d TLS handshakes for a name without a certificate in the last minute\n", dropped)
					dropped = 0
				}
				if lostN > 0 {
					_, _ = fmt.Fprintf(w, "%d request log lines lost in the last minute (send() to syslog failed)\n", lostN)
					lostN = 0
				}
				mu.Unlock()
			}
		}
	}()
	defer func() {
		close(done)
		<-finished
	}()
	for {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 4096), 256<<10)
		for sc.Scan() {
			line := sc.Bytes()
			// Everything after ", client: " is a visitor's text (the request
			// line, the host, the referrer). The marks are looked for in the
			// head only, and such a line never starts or ends a key skip.
			head, visitor := line, false
			if i := bytes.Index(line, clientMark); i >= 0 {
				head, visitor = line[:i], true
			}
			named := bytes.Contains(line, keyMark)
			switch {
			case visitor && named:
				// dropped as before, as one line
			case skipping:
				skipped++
				switch {
				case isKeyEnd(line):
					skipping = false
				case skipped >= maxKeyLines:
					skipping = false
					write([]byte("an unterminated private key block was cut\n"))
				}
			case named:
				// a real BEGIN line starts the skip; any other mention is one line
				if isKeyBegin(line) && !isKeyEnd(line) {
					skipping, skipped = true, 0
				}
			case bytes.Contains(head, noCertMark) && bytes.Contains(head, noStartMark):
				mu.Lock()
				dropped++
				mu.Unlock()
			case isLost(head):
				if lost != nil {
					lost()
				}
				mu.Lock()
				lostN++
				mu.Unlock()
			case bytes.Contains(head, busyMark):
				if busy != nil {
					busy()
				}
			default:
				write(append(line, '\n'))
			}
		}
		if sc.Err() == nil {
			return
		}
		// bufio.ErrTooLong: nginx's own lines are cut at 2 KiB, so this is no
		// nginx line; it is lost and the scan starts again.
	}
}
