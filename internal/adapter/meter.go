package adapter

import (
	"crypto/rand"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The Meter counts every request line the adapter reads, before any bound,
// and turns the totals into counter lines and the proxy line (round 15d,
// sections 2.1 and 3a). It is the only place that counts; Reporter.add is the
// only caller of Observe.

// Prefix is what the Meter counts from a log line: the fixed fields that stand
// BEFORE host and path in both log formats (S9), so that a datagram cut by a
// long URL still counts. No string from the line other than ID and Backend is
// read, and neither becomes a map key unless it is in the applied table (S7).
type Prefix struct {
	ID       string // the route's id; empty: no route took the request
	Status   int    // after the 499 rule of Reporter.add
	Duration time.Duration
	BytesIn  int64
	BytesOut int64
	Backend  string // the replica's address; empty: the proxy answered itself
	Reason   string // one of the closed list (sdk.Reasons), or empty; with the status it decides what a route in mode "errors" sends
}

// Own is what the proxy itself reports, handed in by a func of the adapter at
// each Flush. A proxy that cannot report a field leaves it zero. The Meter
// never lets a reported total fall: the core refuses a total that does.
type Own struct {
	ProxyRequests       uint64 // the proxy's own request count
	ConnectionsAccepted uint64
	LinesLost           uint64 // the proxy's own exact count of log lines it could not send
}

// latencyBounds are sdk.LatencyBoundsMS as durations.
var latencyBounds = func() (b [sdk.LatencyBuckets - 1]time.Duration) {
	for i, ms := range sdk.LatencyBoundsMS {
		b[i] = time.Duration(ms * float64(time.Millisecond))
	}
	return
}()

// route is the state of one route of the applied table. Its map of backends
// has only the addresses of the table.
type route struct {
	status   [sdk.StatusClasses]uint64
	latency  [sdk.LatencyBuckets]uint64
	bytesIn  uint64
	bytesOut uint64
	byProxy  uint64
	skipped  uint64
	backends map[string]*[2]uint64 // address to [requests, 5xx] of the table in force
	old      map[string]*[2]uint64 // the same of the table before it, dropped at the next SetTable
	dirty    bool
	access   string // the route's mode of the table in force: "", all, errors or off

	// the line bucket
	tokens float64
	last   time.Time
}

// allow is the bucket of lines that are sent on: sdk.LineRate a second, a
// burst of sdk.LineBurst.
func (r *route) allow(now time.Time) bool {
	if r.last.IsZero() {
		r.tokens = sdk.LineBurst
	} else if el := now.Sub(r.last).Seconds(); el > 0 {
		r.tokens = min(sdk.LineBurst, r.tokens+el*sdk.LineRate)
	}
	r.last = now
	if r.tokens >= 1 {
		r.tokens--
		return true
	}
	return false
}

// seenProxy is what the last proxy line said, to find out whether it changed.
type seenProxy struct {
	unrouted [sdk.StatusClasses]uint64
	unBytes  [2]uint64
	lines    uint64
	dropped  uint64
	own      Own
}

// Meter holds the totals. It is safe for concurrent use: Observe is called by
// the reading goroutine, Flush by the pump, SetTable by the apply hook.
type Meter struct {
	epoch string
	now   func() time.Time

	mu       sync.Mutex
	own      func() Own
	routes   map[string]*route // only the ids of the applied table (S7)
	prev     map[string]*route // routes of the table before it that are not in it: one apply more
	unrouted [sdk.StatusClasses]uint64
	unBytes  [2]uint64 // in, out
	lines    uint64    // lines read
	dropped  uint64    // request lines the adapter dropped itself (cumulative)
	sent     seenProxy
	ownMax   Own // the highest of each own number reported so far
	busy     bool
}

// NewMeter makes a Meter with a new random epoch (1 to 32 of [a-z0-9]). own is
// called at each Flush and may be nil; now is the clock of the line bucket
// (nil: time.Now).
func NewMeter(own func() Own, now func() time.Time) *Meter {
	if now == nil {
		now = time.Now
	}
	return &Meter{epoch: newEpoch(), now: now, own: own, routes: map[string]*route{}}
}

func newEpoch() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail on supported systems; a time-based epoch
		// still differs between starts.
		n := uint64(time.Now().UnixNano())
		for i := range b {
			b[i] = byte(n >> (uint(i) * 5))
		}
	}
	for i, v := range b {
		b[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(b[:])
}

// SetOwn replaces the func that reports the proxy's own numbers.
func (m *Meter) SetOwn(own func() Own) {
	m.mu.Lock()
	m.own = own
	m.mu.Unlock()
}

// SetTable replaces the keys the Meter may count: the route ids of the table
// just applied and each route's backend addresses. The routes and backends of
// the table before it are kept for ONE more apply (lookup falls back to them,
// Flush still sends them): the old proxy still answers while a new table is
// being applied, a failed apply is followed by SetTable(old), and a route may
// come back. What is in neither of the last two tables is pruned. Memory is
// bounded at two tables. Called at every apply.
func (m *Meter) SetTable(t sdk.ProxyTable) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[string]*route, len(t.Routes))
	for _, tr := range t.Routes {
		if tr.ID == "" || next[tr.ID] != nil {
			continue
		}
		rs := m.routes[tr.ID]
		if rs == nil {
			rs = m.prev[tr.ID]
		}
		if rs == nil {
			rs = &route{}
		}
		bs := make(map[string]*[2]uint64, len(tr.Backends))
		for _, b := range tr.Backends {
			if c := rs.backends[b.Addr]; c != nil {
				bs[b.Addr] = c
			} else if c := rs.old[b.Addr]; c != nil {
				bs[b.Addr] = c
			} else {
				bs[b.Addr] = new([2]uint64)
			}
		}
		rs.old, rs.backends = rs.backends, bs
		rs.access = tr.Access
		next[tr.ID] = rs
	}
	prev := map[string]*route{}
	for id, rs := range m.routes {
		if next[id] == nil {
			prev[id] = rs
		}
	}
	m.routes, m.prev = next, prev
}

// state is the route's state in the table in force, else in the one before it.
// Called with mu held.
func (m *Meter) state(id string) *route {
	if rs := m.routes[id]; rs != nil {
		return rs
	}
	return m.prev[id]
}

// backend is the counters of a replica of the table in force, else of the one
// before it.
func (rs *route) backend(addr string) *[2]uint64 {
	if c := rs.backends[addr]; c != nil {
		return c
	}
	return rs.old[addr]
}

// statusClass is the index of a status in the five classes. A status outside
// 100 to 599 is an error of the proxy: counted as 5xx.
func statusClass(s int) int {
	if s < 100 || s > 599 {
		return sdk.StatusClasses - 1
	}
	return s/100 - 1
}

// latencyBucket is the first bucket whose bound is not below d.
func latencyBucket(d time.Duration) int {
	for i, b := range latencyBounds {
		if d <= b {
			return i
		}
	}
	return sdk.LatencyBuckets - 1
}

// Observe counts one request, from the prefix of its line. A line with an ID
// that is not in the table counts as unrouted, like one with no ID, and is
// not sent. It reports whether the line may be sent on to the core: false when
// the route's mode is off, or errors and the request was not one (status
// below 400 and no reason: the counters are the same in every mode and the
// line is not a loss), when the route's bucket (sdk.LineRate, sdk.LineBurst)
// is empty (the line is counted in lines_skipped) or the line has no route.
// It does not allocate.
func (m *Meter) Observe(p Prefix) (send bool) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lines++
	cls := statusClass(p.Status)
	in, out := uint64(max(p.BytesIn, 0)), uint64(max(p.BytesOut, 0))
	rs := m.state(p.ID)
	if p.ID == "" || rs == nil {
		m.unrouted[cls]++
		m.unBytes[0] += in
		m.unBytes[1] += out
		return false
	}
	rs.status[cls]++
	rs.latency[latencyBucket(p.Duration)]++
	rs.bytesIn += in
	rs.bytesOut += out
	if p.Backend == "" {
		rs.byProxy++
	} else if c := rs.backend(p.Backend); c != nil {
		c[0]++
		if cls == 4 {
			c[1]++
		}
	}
	rs.dirty = true
	switch rs.access {
	case sdk.AccessOff:
		// The core counts password failures for its guessing alarm and keeps the
		// line only when the mode would; the line of a counted failure (reason
		// password_wrong) gets through here, the same bucket limits it. The 401
		// without credentials does not: an outsider could hold the alarm up.
		if p.Reason != sdk.ReasonPasswordWrong {
			return false
		}
	case sdk.AccessErrors:
		if p.Status < 400 && p.Reason == "" {
			return false
		}
	}
	if rs.allow(now) {
		return true
	}
	rs.skipped++
	return false
}

// counterLine is the counter line of a route. The backends of the table in
// force and of the one before it go in when they counted a request; if the
// line, as it is encoded, would pass sdk.MaxCounterLineBytes (the newline
// included), they are left out. The length is measured, not estimated: an
// address may be an IPv6 one and a count has up to 20 digits.
func counterLine(id string, rs *route, now time.Time) sdk.ProxyLine {
	rc := &sdk.RouteCounters{
		Status: slices.Clone(rs.status[:]), Latency: slices.Clone(rs.latency[:]),
		BytesIn: rs.bytesIn, BytesOut: rs.bytesOut, ByProxy: rs.byProxy, LinesSkipped: rs.skipped,
	}
	for _, set := range []map[string]*[2]uint64{rs.backends, rs.old} {
		for addr, c := range set {
			if c[0] == 0 {
				continue
			}
			if _, dup := rc.Backends[addr]; dup {
				continue
			}
			if rc.Backends == nil {
				rc.Backends = make(map[string][2]uint64, len(rs.backends))
			}
			rc.Backends[addr] = *c
		}
	}
	l := sdk.ProxyLine{ID: id, Time: now, Counters: rc}
	if rc.Backends != nil {
		if b, err := json.Marshal(l); err != nil || len(b)+1 > sdk.MaxCounterLineBytes {
			rc.Backends = nil
		}
	}
	return l
}

// CountDropped adds n request lines the adapter dropped itself: a line over
// the byte bound of the pending lines, one it could not read, one in a call
// that failed. It is the proxy line's lines_dropped (cumulative).
func (m *Meter) CountDropped(n int) {
	if n <= 0 {
		return
	}
	m.mu.Lock()
	m.dropped += uint64(n)
	m.mu.Unlock()
}

// LinesRead is the number of lines Observe has counted.
func (m *Meter) LinesRead() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lines
}

// Resend marks every route as changed, so that the next Flush sends all the
// totals again. The reporter calls it when a call that carried counters
// failed; the totals are cumulative, so nothing was lost.
func (m *Meter) Resend() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rs := range m.routes {
		rs.dirty = true
	}
	for _, rs := range m.prev {
		rs.dirty = true
	}
	m.sent = seenProxy{}
}

// Flush returns the counter lines of the routes whose totals changed since
// the last Flush (ID and Counters set) and the proxy line (Proxy set; ok is
// false when nothing changed in it, at rest). The caller sends them FIRST in
// the call (S8), the proxy line before the counter lines, so that a call cut
// short loses counter lines and not the proxy's totals. A counter line over
// sdk.MaxCounterLineBytes is returned without Backends.
func (m *Meter) Flush() (counters []sdk.ProxyLine, proxy sdk.ProxyLine, ok bool) {
	m.mu.Lock()
	own := m.own
	m.mu.Unlock()
	var o Own
	if own != nil {
		o = own() // outside the lock: it may ask the proxy
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	o.ProxyRequests = max(o.ProxyRequests, m.ownMax.ProxyRequests)
	o.ConnectionsAccepted = max(o.ConnectionsAccepted, m.ownMax.ConnectionsAccepted)
	o.LinesLost = max(o.LinesLost, m.ownMax.LinesLost)
	m.ownMax = o

	m.busy = false
	for _, set := range []map[string]*route{m.routes, m.prev} {
		for id, rs := range set {
			if !rs.dirty {
				continue
			}
			rs.dirty = false
			m.busy = true
			counters = append(counters, counterLine(id, rs, now))
		}
	}
	slices.SortFunc(counters, func(a, b sdk.ProxyLine) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})

	cur := seenProxy{unrouted: m.unrouted, unBytes: m.unBytes, lines: m.lines, dropped: m.dropped, own: o}
	if cur.unrouted != m.sent.unrouted || cur.unBytes != m.sent.unBytes || cur.lines != m.sent.lines {
		m.busy = true
	}
	if cur == m.sent {
		return counters, sdk.ProxyLine{}, false
	}
	m.sent = cur
	proxy = sdk.ProxyLine{Time: now, Proxy: &sdk.ProxyCounters{
		Epoch: m.epoch, Unrouted: slices.Clone(cur.unrouted[:]), UnroutedBytes: slices.Clone(cur.unBytes[:]),
		ConnectionsAccepted: o.ConnectionsAccepted, ProxyRequests: o.ProxyRequests,
		LinesRead: cur.lines, LinesLost: o.LinesLost, LinesDropped: cur.dropped,
	}}
	return counters, proxy, true
}

// Busy reports whether the last Flush found traffic since the one before, so
// that the pump keeps its one-second timer while traffic flows and has none at
// rest. A change of the proxy's own numbers alone does not keep it busy: the
// flush after the traffic stopped sends them once and the timer stops.
func (m *Meter) Busy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.busy
}
