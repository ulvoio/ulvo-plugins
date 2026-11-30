package adapter

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"time"
)

var (
	keyMark = []byte("PRIVATE KEY")
	endMark = []byte("END")
)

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

const noCertEvery = time.Minute

// now is the clock of the summary line (a test replaces it).
var now = time.Now

// FilterKeys copies nginx's diagnostics to w, except every line that names a
// private key and, after a BEGIN line, everything up to the matching END line:
// nginx prints the text of a key it cannot load. A busy mark is not copied: it
// calls busy (which may be nil). The line of a handshake without a certificate
// is not copied either. A line too long for the buffer is dropped,
// never passed on.
func FilterKeys(r io.Reader, w io.Writer, busy func()) {
	skipping := false
	dropped := 0
	var first time.Time
	for {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 4096), 256<<10)
		for sc.Scan() {
			line := sc.Bytes()
			named := bytes.Contains(line, keyMark)
			end := named && bytes.Contains(line, endMark)
			switch {
			case skipping:
				skipping = !end
			case named:
				skipping = !end // a BEGIN line starts the skip, a one-line mention ends it
			case bytes.Contains(line, noCertMark) && bytes.Contains(line, noStartMark):
				// No timer: the summary is written by the first such line
				// that comes after the minute, so an idle proxy costs nothing.
				t := now()
				if dropped == 0 {
					first = t
				}
				dropped++
				if t.Sub(first) >= noCertEvery {
					_, _ = fmt.Fprintf(w, "%d TLS handshakes for a name without a certificate in the last minute\n", dropped)
					dropped = 0
				}
			case bytes.Contains(line, busyMark):
				if busy != nil {
					busy()
				}
			default:
				_, _ = w.Write(append(line, '\n'))
			}
		}
		if sc.Err() == nil {
			return
		}
		// bufio.ErrTooLong: nginx's own lines are cut at 2 KiB, so this is no
		// nginx line; it is lost and the scan starts again.
	}
}
