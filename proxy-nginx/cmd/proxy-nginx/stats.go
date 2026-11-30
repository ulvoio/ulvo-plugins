package main

import (
	"fmt"
	"strings"
	"sync"

	"github.com/podos-org/podos-plugins/internal/adapter"
)

// stub is what nginx's stub_status page says.
type stub struct {
	Accepts, Requests         uint64
	Reading, Writing, Waiting uint64
}

// parseStub reads the page of stub_status:
//
//	Active connections: 291
//	server accepts handled requests
//	 16630948 16630948 31070465
//	Reading: 6 Writing: 179 Waiting: 106
func parseStub(b []byte) (stub, error) {
	var s stub
	var active, handled uint64
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 {
		return s, fmt.Errorf("stub_status: %d lines", len(lines))
	}
	if _, err := fmt.Sscanf(lines[0], "Active connections: %d", &active); err != nil {
		return s, fmt.Errorf("stub_status: %w", err)
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(lines[2]), "%d %d %d", &s.Accepts, &handled, &s.Requests); err != nil {
		return s, fmt.Errorf("stub_status: %w", err)
	}
	if _, err := fmt.Sscanf(lines[3], "Reading: %d Writing: %d Waiting: %d", &s.Reading, &s.Writing, &s.Waiting); err != nil {
		return s, fmt.Errorf("stub_status: %w", err)
	}
	return s, nil
}

// ownStats turns stub_status into adapter.Own. It is called by the Meter at a
// flush while busy and by nothing else: no timer reads it.
type ownStats struct {
	get   func(path string) ([]byte, error) // the control socket; it counts its own calls
	calls func() uint64                     // control requests since this nginx started
	lost  func() uint64                     // log lines nginx said it could not send (its own warnings, counted by the stderr filter)

	mu               sync.Mutex
	lastReq, baseReq uint64 // requests of the processes before a restart
	lastAcc, baseAcc uint64
}

// read returns the three numbers, or the zero Own when nginx has no stub page
// or does not answer (the numbers are then absent, not wrong).
//
// ProxyRequests is nginx's `requests` less the adapter's own control requests
// (this read included: it counts itself before it is made). LinesLost is exact:
// the number of warnings nginx wrote for a log line it could not send (one
// per lost line), counted by the stderr filter; it only grows.
func (o *ownStats) read() adapter.Own {
	b, err := o.get("/stub")
	if err != nil {
		return adapter.Own{}
	}
	s, err := parseStub(b)
	if err != nil {
		return adapter.Own{}
	}
	own := uint64(0)
	if c := o.calls(); s.Requests > c {
		own = s.Requests - c
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if own < o.lastReq || s.Accepts < o.lastAcc { // nginx started again: its counters began at 0
		o.baseReq += o.lastReq
		o.baseAcc += o.lastAcc
	}
	o.lastReq, o.lastAcc = own, s.Accepts
	req := o.baseReq + own
	var lost uint64
	if o.lost != nil {
		lost = o.lost()
	}
	return adapter.Own{ProxyRequests: req, ConnectionsAccepted: o.baseAcc + s.Accepts, LinesLost: lost}
}
