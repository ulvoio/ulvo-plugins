package main

import (
	"bufio"
	"bytes"
	"io"
)

var (
	keyMark = []byte("PRIVATE KEY")
	endMark = []byte("END")
)

// busyMark is what route.js logs when a route's in-flight count goes from 0 to
// 1: the adapter polls the counters only after it (or after a request line).
var busyMark = []byte("js: podos-busy")

// filterKeys copies nginx's diagnostics to w, except every line that names a
// private key and, after a BEGIN line, everything up to the matching END line:
// nginx prints the text of a key it cannot load. A busy mark is not copied: it
// calls busy (which may be nil). A line too long for the buffer is dropped,
// never passed on.
func filterKeys(r io.Reader, w io.Writer, busy func()) {
	skipping := false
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
