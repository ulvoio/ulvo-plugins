// Package adapter holds what the proxy adapters share: the request-line pump,
// the reaper, parent-death, the checks of handed-over sockets and the stderr
// filter.
package adapter

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

const (
	batchLines = 500
	// batchBytes bounds the request lines of one call (an estimate of their
	// encoded size), so that the core's cut of a body at 1 MiB never takes the
	// totals (S28). Counter and proxy lines stand first and do not count.
	batchBytes = 512 << 10
	// maxPendingBytes bounds the lines waiting for the next call, by bytes and
	// not by lines (S27): over it a line is dropped and counted.
	maxPendingBytes = 2 << 20
	// maxRouteBytes is the share of one route in the pending queue, so that a
	// flooded route cannot take the queue from the others while the core is
	// slow or away (S3).
	maxRouteBytes = 256 << 10
)

// THE LOG LINE, the contract of both proxies (round 15d S9, round 15e S24).
// One JSON object of flat "key":value pairs, escaped by the proxy, at most
// sdk.LogLineBytes long (the adapter's read buffer). The Meter counts from the
// PREFIX, so a line cut by a long URL still counts, and a line that is cut is
// still sent with what could be read (the path cut, S24). Order:
//
//	id s d i o [f z] b   the prefix: needed to count
//	n                    (nginx) the reason, in the words of sdk.Reasons
//	t m h c r u ua rf    the fields of the line that is sent
//	p                    the path, LAST of the text: a cut loses only its end
//
// Keys (string unless said):
//
//	id  the route's id; "" when no route took the request
//	s   status (number; 0 or below: the client left, counted as 499)
//	d   seconds from the first byte of the request to the last of the answer (number)
//	i   o  bytes with headers, in and out (numbers)
//	b   the replica that answered ("-", "-:-" or "" for none; nginx lists every one tried)
//	f   HAProxy's termination state (%ts); absent for nginx
//	z   the in-flight decrement mark: not read here
//	n   the reason, one of sdk.Reasons, else ignored
//	t   start of the request, Unix seconds with milliseconds (number)
//	m   method; h host; c client address; r request id ([0-9a-f-]{1,36}, else dropped)
//	u   upstream (backend) response time in seconds: a number, a string with a
//	    number, "-", absent; or nginx's list "0.002, 0.010" (the last one answered)
//	ua  the User-Agent header (cut again at sdk.MaxUserAgentBytes)
//	rf  the Referer header; the adapter reduces it to scheme://host, whatever
//	    the proxy sent (a proxy may send less; never more than the header)
//	p   the path with or without a query: the adapter cuts at "?" and at
//	    sdk.MaxPathBytes; a proxy should not write the query at all (S8)
//
// A proxy writes no other header. Duration is nginx $request_time, HAProxy
// %Ta; bytes are with headers (nginx $request_length and $bytes_sent,
// HAProxy %U and %B). A key may be missing: its field is then empty. The first
// of a key wins.

// Reporter reads the request lines the proxy sends to the datagram socket and
// sends them, with the in-flight gauges, to the core: one goroutine reads,
// one sends; nothing per route.
type Reporter struct {
	log    *slog.Logger
	gauges func() map[string]int // route ID to requests in flight; nil: the proxy did not answer
	mu     sync.Mutex
	pend   []sdk.ProxyLine
	// pendBytes is the estimated encoded size of pend (lineSize).
	pendBytes int
	// routeBytes is the same by route (only ids of the applied table: the
	// Meter lets no other line through); it starts again at each take.
	routeBytes map[string]int
	// base is cancelled when the pump stops, so that a call in progress ends.
	base       context.Context
	reasonHook func(status int, flags, backend string) string
	// drop counts the lines dropped since the last send, for the log; the
	// cumulative count is the Meter's (CountDropped).
	drop    int
	soon    chan struct{}
	full    chan struct{}
	poke    chan struct{} // a request began (nginx said so) or the status hook was called
	last    map[string]int
	anyBusy bool // the last poll saw a request in flight
	cli     func() *sdk.Client
	meter   *Meter
}

// NewReporter makes a reporter; gauges returns the in-flight count by route ID (nil when the proxy cannot be asked), cli the core's client (nil before the first apply).
func NewReporter(log *slog.Logger, gauges func() map[string]int, cli func() *sdk.Client) *Reporter {
	return &Reporter{log: log, gauges: gauges, soon: make(chan struct{}, 1), full: make(chan struct{}, 1), poke: make(chan struct{}, 1),
		last: map[string]int{}, cli: cli, meter: NewMeter(nil, nil)}
}

// Wake asks the pump for a look at the in-flight counters.
func (r *Reporter) Wake() {
	select {
	case r.poke <- struct{}{}:
	default:
	}
}

// Read parses the datagrams of JSON request lines from pc until it fails.
func (r *Reporter) Read(pc net.PacketConn) {
	buf := make([]byte, sdk.LogLineBytes)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		r.add(buf[:n])
	}
}

// SetReasonFunc sets the proxy's own wording of a reason (nil: none; nginx
// words it in its log format). f is called by the reading goroutine with the
// status AFTER the 499 rule, the termination flags (key "f") and the backend
// ("b"); only an answer of the closed list sdk.Reasons is kept. Set it before Read.
func (r *Reporter) SetReasonFunc(f func(status int, flags, backend string) string) { r.reasonHook = f }

// Meter returns the Meter of the reporter: the adapter calls SetTable (just
// before the proxy takes a new table; again with the old one when the apply
// fails) and SetOwn (the proxy's own numbers), and reads LinesRead for an
// estimate of lines lost.
func (r *Reporter) Meter() *Meter { return r.meter }

// add is the ONE place that calls Meter.Observe: for every datagram, from its
// prefix, before any bound. The line is then sent on only when Observe says so.
func (r *Reporter) add(b []byte) {
	i := bytes.IndexByte(b, '{')
	if i < 0 {
		return
	}
	b = b[i:]
	sc, ok := scanPrefix(b)
	if !ok {
		// Cut before the whole prefix (H7), or not a request line: dropped and
		// counted (lines_dropped).
		r.mu.Lock()
		r.drop++
		r.mu.Unlock()
		r.meter.CountDropped(1)
		return
	}
	// Aborted before a response: the status nginx gives a client that left (0
	// or below, or one that could not be read, is no 5xx). HAProxy logs 400 for
	// a request the client left while its headers were not whole (termination
	// state CR) and for one it left while the backend worked or its body was
	// on the way (CH: state C, then H). CD (the client left in the data phase)
	// keeps its 400: it may be the backend's own. A response already sent (200
	// and the like) keeps its status.
	if sc.p.Status <= 0 || (sc.p.Status == 400 && (bytes.HasPrefix(sc.term, []byte("CR")) || bytes.HasPrefix(sc.term, []byte("CH")))) {
		sc.p.Status = 499
	}
	sc.p.Reason = reasonOf(r.reasonHook, sc.p.Status, sc.reason, sc.term, sc.p.Backend)
	send := r.meter.Observe(sc.p)
	// A request was counted: the pump looks at the totals within the second,
	// whether the line is sent on or not.
	select {
	case r.soon <- struct{}{}:
	default:
	}
	if !send {
		return
	}
	// A line cut after the prefix is sent with what could be read (the path
	// cut): every request leaves a line (S24); the core drops one that lacks
	// what it needs and counts it as invalid.
	line := buildLine(&sc)
	size := lineSize(&line)
	r.mu.Lock()
	if r.pendBytes+size > maxPendingBytes || r.routeBytes[line.ID]+size > maxRouteBytes {
		r.drop++
		r.mu.Unlock()
		r.meter.CountDropped(1)
		return
	}
	if r.routeBytes == nil {
		r.routeBytes = map[string]int{}
	}
	r.routeBytes[line.ID] += size
	r.pend = append(r.pend, line)
	r.pendBytes += size
	n := len(r.pend)
	r.mu.Unlock()
	if n >= batchLines {
		select {
		case r.full <- struct{}{}:
		default:
		}
	}
}

// Pump sends a second after the first new line or after a request began, and
// goes on every second while something is in flight. At rest it has no timer
// at all: the process sleeps in the kernel until a line, a "request began"
// mark from nginx or the status hook wakes it.
func (r *Reporter) Pump(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.base = ctx
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	var t *time.Timer
	var tc <-chan time.Time // nil: no timer armed
	arm := func() {
		if tc == nil {
			t = time.NewTimer(time.Second)
			tc = t.C
		}
	}
	disarm := func() {
		if t != nil {
			t.Stop()
		}
		t, tc = nil, nil
	}
	defer disarm()
	for {
		select {
		case <-stop:
			return
		case <-r.soon:
			arm()
			continue
		case <-r.poke:
			arm()
			continue
		case <-r.full:
		case <-tc:
		}
		disarm()
		if r.flush() {
			arm()
		}
	}
}

func (r *Reporter) take() []sdk.ProxyLine {
	r.mu.Lock()
	p := r.pend
	r.pend, r.pendBytes = nil, 0
	clear(r.routeBytes)
	drop := r.drop
	r.drop = 0
	r.mu.Unlock()
	// logged after the unlock: a slow stderr must not stall the reader
	if drop > 0 {
		r.log.Warn("request lines dropped", "count", drop)
	}
	return p
}

// flush sends what is pending and the gauges that changed; it reports
// whether something was in flight or sent.
func (r *Reporter) flush() bool {
	c := r.cli()
	if c == nil {
		return false
	}
	// The proxy line and the counter lines go FIRST in the call (S8), the proxy
	// line before the counters: the core cuts a body at 1 MiB, and the totals
	// must not be what is cut.
	counters, proxy, pok := r.meter.Flush()
	lines := counters
	if pok {
		lines = append([]sdk.ProxyLine{proxy}, counters...)
	}
	pend := r.take()
	q := &sendQueue{headLeft: len(lines)}
	q.segs = [][]sdk.ProxyLine{lines, pend, nil}
	busy := len(pend) > 0 || r.meter.Busy()
	r.anyBusy = false
	var gauges []sdk.ProxyLine
	if cur := r.gauges(); cur != nil {
		{
			now := time.Now().UTC()
			seen := map[string]bool{}
			for id, v := range cur {
				seen[id] = true
				if v != 0 {
					busy, r.anyBusy = true, true
				}
				// A non-zero gauge goes at every flush, even unchanged: the plugin
				// outlives the daemon, and a new daemon must learn of a request
				// still open (a WebSocket). A zero goes once, when it changes.
				if old, ok := r.last[id]; !ok && v == 0 || ok && old == v && v == 0 {
					continue
				}
				r.last[id] = v
				gauges = append(gauges, sdk.ProxyLine{ID: id, Time: now, InFlight: &v})
			}
			for id, old := range r.last {
				if !seen[id] {
					delete(r.last, id)
					if old != 0 {
						z := 0
						gauges = append(gauges, sdk.ProxyLine{ID: id, Time: now, InFlight: &z})
					}
				}
			}
		}
	}
	q.segs[2] = gauges
	base := r.base
	if base == nil {
		base = context.Background()
	}
	for {
		batch, head := q.next()
		if len(batch) == 0 {
			break
		}
		ctx, cancel := context.WithTimeout(base, 10*time.Second)
		err := c.ProxyRequests(ctx, batch)
		cancel()
		if err != nil {
			// A call failed: the core is slow or away, and every further call
			// would wait its own timeout. The request lines of this call and of
			// the rest are lost, and counted (the next proxy line carries the
			// number, lines_dropped); the flush ends (S4).
			lost := countRequests(batch) + q.remainingRequests()
			r.meter.CountDropped(lost)
			r.log.Warn("request lines not sent", "lines", len(batch), "request_lines", lost, "error", err.Error())
			if head > 0 || q.headLeft > 0 {
				// The totals are cumulative: sending them all again at the next
				// flush loses nothing.
				r.meter.Resend()
			}
			q.release()
			q.discard()
			break
		}
		q.release()
	}
	return busy
}

// sendQueue hands out the lines of a flush in calls of batchOf lines, without
// copying the pending ones as a whole: the totals, the pending request lines
// and the gauges are three segments, and a call is a slice of one of them,
// or, where it crosses two, one copy of at most batchLines lines.
type sendQueue struct {
	segs     [][]sdk.ProxyLine
	headLeft int // totals not yet handed out: they stand first in segs[0]
	buf      []sdk.ProxyLine
	used     [][]sdk.ProxyLine // the parts handed out by the last next
}

// next hands out the next call and how many of its lines are totals; the call
// is empty when nothing is left. Call release after the call, whatever its
// outcome.
func (q *sendQueue) next() (batch []sdk.ProxyLine, head int) {
	for len(q.segs) > 0 && len(q.segs[0]) == 0 {
		q.segs = q.segs[1:]
	}
	if len(q.segs) == 0 {
		return nil, 0
	}
	w := q.segs[0]
	if len(w) < batchLines && len(q.segs) > 1 {
		q.buf = append(q.buf[:0], w...)
		for _, s := range q.segs[1:] {
			if len(q.buf) >= batchLines {
				break
			}
			q.buf = append(q.buf, s[:min(len(s), batchLines-len(q.buf))]...)
		}
		w = q.buf
	} else if len(w) > batchLines {
		w = w[:batchLines]
	}
	k := batchOf(w, q.headLeft)
	head = min(q.headLeft, k)
	q.headLeft -= head
	for n := k; n > 0; {
		if len(q.segs[0]) == 0 {
			q.segs = q.segs[1:]
			continue
		}
		c := min(n, len(q.segs[0]))
		q.used = append(q.used, q.segs[0][:c])
		q.segs[0] = q.segs[0][c:]
		n -= c
	}
	return w[:k], head
}

// release lets go of the strings of the lines handed out, so that the heap
// holds only what is still to be sent.
func (q *sendQueue) release() {
	for _, u := range q.used {
		clear(u)
	}
	q.used = q.used[:0]
	clear(q.buf)
}

// remainingRequests counts the request lines not yet handed out.
func (q *sendQueue) remainingRequests() (n int) {
	for _, s := range q.segs {
		n += countRequests(s)
	}
	return n
}

// discard drops what is left.
func (q *sendQueue) discard() {
	for _, s := range q.segs {
		clear(s)
	}
	q.segs = nil
}

func countRequests(lines []sdk.ProxyLine) (n int) {
	for i := range lines {
		if isRequestLine(&lines[i]) {
			n++
		}
	}
	return n
}

// batchOf is how many of lines go into the next call: at most batchLines, and
// request lines (every line after the first totals ones) up to batchBytes. At
// least one line goes, so the loop always advances.
func batchOf(lines []sdk.ProxyLine, totals int) int {
	k, size := 0, 0
	for k < len(lines) && k < batchLines {
		if k >= totals {
			n := lineSize(&lines[k])
			if k > 0 && size+n > batchBytes {
				break
			}
			size += n
		}
		k++
	}
	return k
}

// isRequestLine tells a line of one request from a gauge, a counter line and the proxy line.
func isRequestLine(l *sdk.ProxyLine) bool {
	return l.InFlight == nil && l.Counters == nil && l.Proxy == nil
}

// lineSize estimates the encoded size of a request line: its text plus a
// fixed amount for the keys and numbers. It is only for the byte bounds.
func lineSize(l *sdk.ProxyLine) int {
	return 220 + len(l.ID) + len(l.Method) + len(l.Host) + len(l.Path) + len(l.Client) + len(l.Backend) +
		len(l.RequestID) + len(l.Reason) + len(l.UserAgent) + len(l.Referer)
}

// buildLine is the request line the core gets, from what the scan found. Every text field passes its
// rule (fields.go): path without query and cut, referer reduced, request id
// checked, reason from the closed list.
func buildLine(sc *scanned) sdk.ProxyLine {
	l := sdk.ProxyLine{
		ID: sc.p.ID, Status: sc.p.Status, DurationMS: sc.p.Duration.Milliseconds(),
		BytesIn: sc.p.BytesIn, BytesOut: sc.p.BytesOut, Backend: sc.p.Backend, Reason: sc.p.Reason,
		Method:     cleanText(unescapeJSON(sc.m), 32),
		Host:       cleanText(unescapeJSON(sc.h), sdk.MaxHostBytes),
		Path:       cleanPath(unescapeJSON(absentDash(sc.path, true))),
		Client:     cleanText(unescapeJSON(sc.c), 64),
		RequestID:  cleanRequestID(unescapeJSON(sc.r)),
		UserAgent:  cleanUserAgent(unescapeJSON(absentDash(sc.ua, len(sc.term) > 0))),
		Referer:    reduceReferer(unescapeJSON(absentDash(sc.rf, true))),
		UpstreamMS: upstreamMS(sc.u),
	}
	if f, err := strconv.ParseFloat(string(sc.t), 64); err == nil && f > 0 && f < 1e11 {
		l.Time = time.UnixMilli(int64(f * 1000)).UTC()
	}
	return l
}
