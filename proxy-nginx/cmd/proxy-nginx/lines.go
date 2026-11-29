package main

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
}

// reporter reads the request lines nginx sends to the datagram socket and
// sends them, with the in-flight gauges, to the core: one goroutine reads,
// one sends; nothing per route.
type reporter struct {
	log     *slog.Logger
	n       *nginx
	mu      sync.Mutex
	pend    []sdk.ProxyLine
	drop    int
	soon    chan struct{}
	full    chan struct{}
	poke    chan struct{} // a request began (nginx said so) or the status hook was called
	last    map[string]int
	anyBusy bool // the last poll saw a request in flight
	cli     func() *sdk.Client
}

func newReporter(log *slog.Logger, n *nginx, cli func() *sdk.Client) *reporter {
	return &reporter{log: log, n: n, soon: make(chan struct{}, 1), full: make(chan struct{}, 1), poke: make(chan struct{}, 1),
		last: map[string]int{}, cli: cli}
}

// wake asks the pump for a look at the in-flight counters.
func (r *reporter) wake() {
	select {
	case r.poke <- struct{}{}:
	default:
	}
}

func (r *reporter) read(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		r.add(buf[:n])
	}
}

func (r *reporter) add(b []byte) {
	i := bytes.IndexByte(b, '{')
	if i < 0 {
		return
	}
	var l logLine
	if json.Unmarshal(b[i:], &l) != nil || l.ID == "" {
		return // cut line, or a request no route took
	}
	path := l.P
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	backend := l.B
	if j := strings.LastIndex(backend, ", "); j >= 0 {
		backend = backend[j+2:]
	}
	if backend == "-" {
		backend = ""
	}
	line := sdk.ProxyLine{ID: l.ID, Time: time.UnixMilli(int64(l.T * 1000)).UTC(), Method: l.M, Host: l.H, Path: path,
		Status: l.S, DurationMS: int64(l.D * 1000), BytesIn: l.I, BytesOut: l.O, Client: l.C, Backend: backend, RequestID: l.R}
	r.mu.Lock()
	if len(r.pend) >= maxPending {
		r.drop++
		r.mu.Unlock()
		return
	}
	r.pend = append(r.pend, line)
	n := len(r.pend)
	r.mu.Unlock()
	if n == 1 {
		select {
		case r.soon <- struct{}{}:
		default:
		}
	}
	if n >= batchLines {
		select {
		case r.full <- struct{}{}:
		default:
		}
	}
}

// pump sends a second after the first new line or after a request began, and
// goes on every second while something is in flight. At rest it has no timer
// at all: the process sleeps in the kernel until a line, a "request began"
// mark from nginx or the status hook wakes it.
func (r *reporter) pump(stop <-chan struct{}) {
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

func (r *reporter) take() []sdk.ProxyLine {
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
func (r *reporter) flush() bool {
	c := r.cli()
	if c == nil {
		return false
	}
	lines := r.take()
	busy := len(lines) > 0
	r.anyBusy = false
	if b, err := r.n.get("/inflight"); err == nil {
		var cur map[string]float64
		if json.Unmarshal(b, &cur) == nil {
			now := time.Now().UTC()
			seen := map[string]bool{}
			for id, f := range cur {
				v := int(f)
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
		}
		lines = lines[k:]
	}
	return busy
}
