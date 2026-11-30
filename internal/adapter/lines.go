// Package adapter holds what the proxy adapters share: the request-line pump,
// the reaper, parent-death, the checks of handed-over sockets and the stderr
// filter.
package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

const (
	batchLines = 500
	maxPending = 10000
)

// Order of the fields in both log formats (round 15d, S9). The Meter counts
// from the PREFIX of a datagram, so a line cut by a long URL still counts:
//
//	id, status, duration, bytes in, bytes out, backend   (the prefix)
//	then time, method, host, path, client, request id, termination state
//
// Duration is the first byte of the request to the last byte of the response
// (nginx $request_time, HAProxy %Ta); bytes are with headers (nginx
// $request_length and $bytes_sent, HAProxy %U and %B). Tracks "ngx" and "hap"
// change the formats and the parse in this file; the JSON keys below keep
// their names.
//
// logLine is what log_format podos writes (conf.go).
type logLine struct {
	T  float64 `json:"t"`
	ID string  `json:"id"`
	M  string  `json:"m"`
	H  string  `json:"h"`
	P  string  `json:"p"`
	S  int     `json:"s"`
	D  float64 `json:"d"`
	I  int64   `json:"i"`
	O  int64   `json:"o"`
	C  string  `json:"c"`
	B  string  `json:"b"`
	R  string  `json:"r"`
	// F is HAProxy's termination state (%ts), absent for nginx. Its first
	// character is C when the client closed the connection: HAProxy then logs
	// status 400 (or -1) for a request the client simply left.
	F string `json:"f"`
}

// Reporter reads the request lines the proxy sends to the datagram socket and
// sends them, with the in-flight gauges, to the core: one goroutine reads,
// one sends; nothing per route.
type Reporter struct {
	log     *slog.Logger
	gauges  func() map[string]int // route ID to requests in flight; nil: the proxy did not answer
	mu      sync.Mutex
	pend    []sdk.ProxyLine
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
	buf := make([]byte, 4096)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		r.add(buf[:n])
	}
}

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
		// counted in the log.
		r.mu.Lock()
		r.drop++
		r.mu.Unlock()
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
	var l logLine
	if !sc.complete || json.Unmarshal(b, &l) != nil {
		// A line cut after the prefix is counted but has no host and path to
		// send: dropped and counted in the log.
		r.mu.Lock()
		r.drop++
		r.mu.Unlock()
		return
	}
	l.S = sc.p.Status
	path := l.P
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	line := sdk.ProxyLine{ID: l.ID, Time: time.UnixMilli(int64(l.T * 1000)).UTC(), Method: l.M, Host: l.H, Path: path,
		Status: l.S, DurationMS: int64(l.D * 1000), BytesIn: l.I, BytesOut: l.O, Client: l.C, Backend: sc.p.Backend, RequestID: l.R}
	r.mu.Lock()
	if len(r.pend) >= maxPending {
		r.drop++
		r.mu.Unlock()
		return
	}
	r.pend = append(r.pend, line)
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
	defer r.mu.Unlock()
	p := r.pend
	r.pend = nil
	if r.drop > 0 {
		r.log.Warn("request lines dropped", "count", r.drop)
		r.drop = 0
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
	totals := len(lines)
	pend := r.take()
	lines = append(lines, pend...)
	busy := len(pend) > 0 || r.meter.Busy()
	r.anyBusy = false
	if cur := r.gauges(); cur != nil {
		{
			now := time.Now().UTC()
			seen := map[string]bool{}
			for id, v := range cur {
				seen[id] = true
				if v != 0 {
					busy, r.anyBusy = true, true
				}
				if old, ok := r.last[id]; !ok && v == 0 || ok && old == v {
					continue
				}
				r.last[id] = v
				lines = append(lines, sdk.ProxyLine{ID: id, Time: now, InFlight: &v})
			}
			for id, old := range r.last {
				if !seen[id] {
					delete(r.last, id)
					if old != 0 {
						z := 0
						lines = append(lines, sdk.ProxyLine{ID: id, Time: now, InFlight: &z})
					}
				}
			}
		}
	}
	for len(lines) > 0 {
		k := min(len(lines), batchLines)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := c.ProxyRequests(ctx, lines[:k])
		cancel()
		if err != nil {
			r.log.Warn("request lines not sent", "lines", k, "error", err.Error())
			if totals > 0 {
				// The totals are cumulative: sending them all again at the next
				// flush loses nothing.
				r.meter.Resend()
			}
		}
		totals = max(totals-k, 0)
		lines = lines[k:]
	}
	return busy
}
