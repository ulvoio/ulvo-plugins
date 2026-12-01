package main

// Round 15f-2: what the adapter does for the password records, the rate and
// the requests in flight that nginx cannot do for itself: it frees the slots of
// a worker that died, counts the fixed markers of route.js, and reports the
// zones that are full.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// reapEvery is the tick that looks at the master's children. A worker that
// dies is also seen at once, from the line nginx writes for it (see
// markWriter), so the tick is the safety net and the slots of a killed worker
// are given back within a second or two either way.
const reapEvery = 2 * time.Second

// workerPIDs lists the master's children: the workers, the ones that are
// shutting down included (their slots still count). nil when nginx is not
// running or the list cannot be read.
func (n *nginx) workerPIDs() []int {
	pid := int(n.pid.Load())
	if pid == 0 {
		return nil
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil {
		return nil
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if v, err := strconv.Atoi(f); err == nil {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// reapBody is the body of POST /reap.
type reapBody struct {
	Pids []int `json:"pids"`
}

// reap tells nginx which worker pids are alive; route.js deletes the busy and
// inflight keys of every other pid (the slots a dead worker held) and counts
// over the live ones. It posts only when the set changed since the last call
// that went through (a post that fails is made again at the next tick).
func (p *proxy) reap() {
	pids := p.n.workerPIDs()
	if len(pids) == 0 {
		return
	}
	if slices.Equal(pids, p.lastPIDs) { // only reapLoop reads and writes it
		return
	}
	buf, _ := json.Marshal(reapBody{Pids: pids})
	if err := p.n.postRaw("/reap", buf); err != nil {
		return
	}
	p.lastPIDs = pids
}

// reapLoop runs until stop is closed.
func (p *proxy) reapLoop() {
	t := time.NewTicker(reapEvery)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.reap()
		case <-p.reapNow:
			p.reap()
		}
	}
}

// authNotWritten lists the routes of t that name a password record that could
// not be written in the last push (the record was deleted: they answer 503).
func (p *proxy) authNotWritten(t sdk.ProxyTable) []sdk.ProxyRefusedRoute {
	if len(p.authFailed) == 0 {
		return nil
	}
	var out []sdk.ProxyRefusedRoute
	for _, r := range t.Routes {
		if r.Auth != "" && slices.Contains(p.authFailed, r.Auth) {
			out = append(out, sdk.ProxyRefusedRoute{ID: r.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
		}
	}
	return out
}

// authRecordsRefused lists the records of t that are not in force: the ones
// that fail the check (never written) and the ones whose write failed. Each is
// named by its own id, as the protocol says; the routes naming it are closed.
func (p *proxy) authRecordsRefused(t sdk.ProxyTable) []sdk.ProxyRefusedRoute {
	var out []sdk.ProxyRefusedRoute
	for _, a := range t.Auth {
		if !validAuth(a) || slices.Contains(p.authFailed, a.ID) {
			out = append(out, sdk.ProxyRefusedRoute{ID: a.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
		}
	}
	return out
}

// failAuthRound says whether the write of the records of this push fails:
// true once for each flag file in a test build (go build -tags podostest, see
// testhooks_on.go), always false in a product build.
func (p *proxy) failAuthRound() bool { return testFailAuthNext(p.dir) }

// markCounts are the fixed markers route.js writes on nginx's stderr, counted
// as they pass; no text of a line is kept.
type markCounts struct {
	scriptFailures atomic.Int64 // "podos-js-fail <step>"
	filterFailures atomic.Int64 // "podos-js-fail hdr": answers whose Set-Cookie lines were all removed
	cookieRemoved  atomic.Int64 // "podos-cookie-removed <n>": lines that could not be read
}

var (
	failMark    = []byte("podos-js-fail ")
	failHdrMark = []byte("podos-js-fail hdr")
	cookieMark  = []byte("podos-cookie-removed ")
	exitedMark  = []byte(" exited on signal ")
)

// markWriter passes every write to w and counts the markers in it. A worker
// that exits on a signal is announced on reap (nginx logs it at alert level).
type markWriter struct {
	w       io.Writer
	counts  *markCounts
	workers func() // a worker died; may be nil
}

func (m *markWriter) Write(b []byte) (int, error) {
	if bytes.Contains(b, failMark) {
		m.counts.scriptFailures.Add(int64(bytes.Count(b, failMark)))
		m.counts.filterFailures.Add(int64(bytes.Count(b, failHdrMark)))
	}
	if i := bytes.Index(b, cookieMark); i >= 0 {
		rest := b[i+len(cookieMark):]
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if v, err := strconv.Atoi(string(rest[:j])); err == nil {
			m.counts.cookieRemoved.Add(int64(v))
		}
	}
	if m.workers != nil && bytes.Contains(b, exitedMark) && bytes.Contains(b, []byte("worker process")) {
		m.workers()
	}
	return m.w.Write(b)
}

// zonesFull names the dictionaries that were full at any time since the last
// call (the status hook is the caller: route.js keeps a mark for each counter
// zone that had no free page or refused a counter, and GET /full reads and
// clears them) or are full now. A table that evicts its oldest counters is
// full when it has no free page (the eviction itself cannot be counted in
// njs), the others when under 8 KiB are free. The names are the contract's
// (13.13): authfail, rate, busy; auth, routes and hosts are nginx's own.
func (p *proxy) zonesFull() []string {
	var sticky []string
	if b, err := p.n.get("/full"); err == nil {
		sticky = strings.FieldsFunc(string(b), func(r rune) bool { return r == ',' })
	}
	var free map[string]int
	if b, err := p.n.get("/zones"); err == nil {
		var z map[string]struct {
			Free int `json:"free"`
		}
		if json.Unmarshal(b, &z) == nil {
			free = make(map[string]int, len(z))
			for k, v := range z {
				free[k] = v.Free
			}
		}
	}
	return namesFull(free, sticky)
}

// namesFull turns the free bytes of each zone and the names marked since the
// last call into the sorted names of the zones that are full; rate_s and
// rate_m are one name, rate.
func namesFull(free map[string]int, sticky []string) []string {
	set := map[string]bool{}
	for _, name := range []string{"auth", "busy", "routes", "hosts", "authfail", "rate_s", "rate_m"} {
		f, ok := free[name]
		if !ok {
			continue
		}
		limit := 8 << 10
		if strings.HasPrefix(name, "rate_") || name == "authfail" {
			limit = 1
		}
		if f < limit {
			if strings.HasPrefix(name, "rate_") {
				name = "rate"
			}
			set[name] = true
		}
	}
	for _, s := range sticky {
		set[s] = true
	}
	if len(set) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(set))
}

// statusCounters fills the round 15f-2 counters of the status answer.
func (p *proxy) statusCounters(st *sdk.ProxyStatus) {
	st.ZonesFull = p.zonesFull()
	st.ScriptFailures = p.n.marks.scriptFailures.Load()
	st.CookieFilterFailed = p.n.marks.filterFailures.Load()
	st.CookieLinesRemoved = p.n.marks.cookieRemoved.Load()
}
