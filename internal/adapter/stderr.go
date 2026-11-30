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

// visitorMarks start the part of an nginx error line that quotes the visitor:
// the client address, then server, request, upstream, host and referrer, in
// that order. client comes first when there is any; the others are looked for
// too, for a line that has them without it. (HAProxy writes its access logs to
// the log socket, not to stderr, and its stderr lines carry no client address
// in this configuration.)
var visitorMarks = [][]byte{
	[]byte(", client: "), []byte(`, request: "`), []byte(`, upstream: "`), []byte(`, host: "`), []byte(`, referrer: "`),
}

// visitorHead splits a line at its first visitor mark: head is what stands
// before it (the proxy's own words), visitor tells that there was a mark.
func visitorHead(line []byte) (head []byte, visitor bool) {
	cut := -1
	for _, m := range visitorMarks {
		if i := bytes.Index(line, m); i >= 0 && (cut < 0 || i < cut) {
			cut = i
		}
	}
	if cut < 0 {
		return line, false
	}
	return line[:cut], true
}

// maxKeyLines bounds a key skip: a BEGIN line without its END cuts off after
// this many lines.
const maxKeyLines = 200

var (
	keyBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	keyEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

func isKeyEnd(line []byte) bool { return keyEndRe.Match(bytes.TrimSpace(line)) }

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

// nginxStart is how every line nginx writes begins. The three marks above are
// matched only right after it: further on, the text may be a backend's (the
// text of a bad response header is quoted in an error line).
const nginxStart = `^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[[a-z]+\] \d+#\d+: (\*\d+ )?`

var (
	lostRe = regexp.MustCompile(nginxStart + regexp.QuoteMeta(string(lostMark)))
	busyRe = regexp.MustCompile(nginxStart + regexp.QuoteMeta(string(busyMark)))
	// the certificate message ends at "no start line", which stands in the head too
	noCertRe = regexp.MustCompile(nginxStart + regexp.QuoteMeta(string(noCertMark)))
)

// lineKind is what the head of a line is, by nginx's own start.
type lineKind int

const (
	kindOther lineKind = iota
	kindNoCert
	kindLost
	kindBusy
)

func classify(head []byte) lineKind {
	switch {
	case noCertRe.Match(head) && bytes.Contains(head, noStartMark):
		return kindNoCert
	case lostRe.Match(head):
		return kindLost
	case busyRe.Match(head):
		return kindBusy
	}
	return kindOther
}

// maxCutLine is the length from which a line without a visitor mark is taken
// for one nginx cut at its 2,048-byte buffer (its ", client: ..." went with
// the cut): its text may be a backend's, so it is counted and not copied.
const maxCutLine = 2040

// startsKey tells a line that opens a key block: the BEGIN line stands at its
// start, or after nginx's quote of the key (data:).
func startsKey(line []byte) bool {
	t := bytes.TrimSpace(line)
	loc := keyBeginRe.FindIndex(t)
	if loc == nil || isKeyEnd(t) {
		return false
	}
	return loc[0] == 0 || bytes.Contains(t[:loc[0]], []byte(`"data:`))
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
	dropped, lostN, singles := 0, 0, 0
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
				if singles > 0 {
					_, _ = fmt.Fprintf(w, "%d proxy log lines about single requests were not kept in the last minute\n", singles)
					singles = 0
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
			// Everything from ", client: " on is a visitor's text (the address,
			// the request line, the host, the referrer): S13. Such a line is
			// classified FIRST, from its head only, and is never copied: the key
			// filter, the lost mark and the busy mark must not see visitor text
			// (a visitor could latch a skip or fake a count with it), and such a
			// line never starts or ends a key skip. What the head says is still
			// recognised and counted (a handshake without a certificate, the lost
			// mark, the busy mark); every other one is counted into the summary
			// of single requests.
			if head, visitor := visitorHead(line); visitor {
				switch classify(head) {
				case kindNoCert:
					mu.Lock()
					dropped++
					mu.Unlock()
				case kindLost:
					if lost != nil {
						lost()
					}
					mu.Lock()
					lostN++
					mu.Unlock()
				case kindBusy:
					if busy != nil {
						busy()
					}
				default:
					mu.Lock()
					singles++
					mu.Unlock()
				}
				continue
			}
			if len(line) >= maxCutLine {
				mu.Lock()
				singles++
				mu.Unlock()
				continue
			}
			named := bytes.Contains(line, keyMark)
			kind := classify(line)
			switch {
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
				if startsKey(line) {
					skipping, skipped = true, 0
				}
			case kind == kindNoCert:
				mu.Lock()
				dropped++
				mu.Unlock()
			case kind == kindLost:
				if lost != nil {
					lost()
				}
				mu.Lock()
				lostN++
				mu.Unlock()
			case kind == kindBusy:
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
