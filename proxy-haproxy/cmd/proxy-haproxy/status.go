package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 15f-2: the counters of the status answer (PROTOCOL.md 13.13).

// reloadLog remembers when the proxy reloaded: a reload starts a new process
// with empty stick tables, so every lock, rate count and in-flight count of
// the old one is lost (design 11.1). The core shows a server problem over
// pathrule.ReloadsPerHour in an hour.
type reloadLog struct {
	mu sync.Mutex
	at []time.Time
}

func (l *reloadLog) note(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = append(l.trim(now), now)
}

func (l *reloadLog) lastHour(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = l.trim(now)
	return len(l.at)
}

// trim drops what is older than an hour (called with mu held).
func (l *reloadLog) trim(now time.Time) []time.Time {
	keep := l.at[:0]
	for _, t := range l.at {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	return keep
}

// luaStats are the counters of the script (`ulvo stats` on the runtime socket).
type luaStats struct{ Fail, CookieRemoved, CookieFailed int64 }

func (a luaStats) plus(b luaStats) luaStats {
	return luaStats{a.Fail + b.Fail, a.CookieRemoved + b.CookieRemoved, a.CookieFailed + b.CookieFailed}
}

// parseLuaStats reads "fail=N cookie_lines_removed=N cookie_filter_failed=N".
func parseLuaStats(reply string) (luaStats, error) {
	var s luaStats
	n := 0
	for _, f := range strings.Fields(reply) {
		k, v, ok := strings.Cut(f, "=")
		x, err := strconv.ParseInt(v, 10, 64)
		if !ok || err != nil || x < 0 {
			return luaStats{}, fmt.Errorf("ulvo stats: unexpected answer")
		}
		switch k {
		case "fail":
			s.Fail = x
		case "cookie_lines_removed":
			s.CookieRemoved = x
		case "cookie_filter_failed":
			s.CookieFailed = x
		default:
			continue
		}
		n++
	}
	if n != 3 {
		return luaStats{}, fmt.Errorf("ulvo stats: unexpected answer")
	}
	return s, nil
}

// readLua reads the running process's counters; the last reading stands when
// the read fails.
func (p *proxy) readLua() luaStats {
	p.luaMu.Lock()
	defer p.luaMu.Unlock()
	if reply, err := p.rc.do("ulvo stats", "", 4<<10); err == nil {
		if s, err := parseLuaStats(reply); err == nil {
			p.luaSeen = s
		}
	}
	return p.luaBase.plus(p.luaSeen)
}

// noteReload counts a reload and folds the old process's script counters into
// the base before the new process starts at zero. Called before the start.
func (p *proxy) noteReload() {
	p.reloads.note(time.Now())
	p.readLua()
	p.luaMu.Lock()
	p.luaBase, p.luaSeen = p.luaBase.plus(p.luaSeen), luaStats{}
	p.luaMu.Unlock()
	p.zones.fold(p)
}

// zoneNames are the zones the status names, in order: a stick table's short
// name, "rate" for both of the rate's tables.
var zoneNames = []string{"authfail", "authfail48", "rate", "busy"}

// zoneLog keeps what the script counted of the requests a stick table had no
// entry for (ulvo_zone: every entry held by a live stream, so the request was
// refused with a 503 or, for the lock's counter, counted by nobody). The counts
// are of the running process; a reload starts the next at zero, so the ones
// before it are folded into base. reported is the total at the last status.
type zoneLog struct {
	mu       sync.Mutex
	base     map[string]int64
	seen     map[string]int64
	reported map[string]int64
	full     map[string]bool // zones whose table was full since the last status call
}

// read takes the running process's counts; the last reading stands when the
// read fails.
func (z *zoneLog) read(p *proxy) {
	reply, err := p.rc.do("ulvo zones", "", 4<<10)
	if err != nil {
		return
	}
	got := map[string]int64{}
	for _, f := range strings.Fields(reply) {
		k, v, ok := strings.Cut(f, "=")
		x, err := strconv.ParseInt(v, 10, 64)
		if !ok || err != nil || x < 0 || !slices.Contains(zoneNames, k) {
			return
		}
		got[k] = x
	}
	z.mu.Lock()
	z.seen = got
	z.mu.Unlock()
}

// fold moves the old process's counts into base (before the new one starts).
func (z *zoneLog) fold(p *proxy) {
	z.read(p)
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.base == nil {
		z.base = map[string]int64{}
	}
	for k, v := range z.seen {
		z.base[k] += v
	}
	z.seen = nil
}

// take returns the zones that refused a tracking since the last call (sticky
// until read, then cleared) and the total of such requests since start.
func (z *zoneLog) take(p *proxy) (names []string, total int64) {
	z.read(p)
	z.mu.Lock()
	defer z.mu.Unlock()
	rep := map[string]int64{}
	for _, n := range zoneNames {
		t := z.base[n] + z.seen[n]
		total += t
		rep[n] = t
		if t > z.reported[n] {
			names = append(names, n)
		}
	}
	z.reported = rep
	return names, total
}

// sampleTables looks at the size and use of every stick table (`show table`
// with no argument prints one header line for each and no entry, so it costs
// the same however full the tables are) and remembers the zones of the full
// ones until the next status call. A full table purges its oldest entry to
// make room for a new one, so it stands at size-1 or size: both are full. An
// entry lives 2 to 120 seconds, so a flood leaves a full table for a time and
// the status must not depend on the moment it is asked (13.13: "at any time
// since the previous status call"). The pump calls this once a second while
// requests flow (gauges); at rest nothing runs.
func (p *proxy) sampleTables() {
	reply, err := p.rc.do("show table", "", 4<<10)
	if err != nil {
		return
	}
	for _, head := range strings.Split(reply, "\n") {
		name, size, used := tableUse(head)
		short := strings.TrimPrefix(name, "st_")
		if short == name || size <= 0 || used+1 < size {
			continue
		}
		zone, _, _ := strings.Cut(short, "_")
		p.zones.markFull(zone)
	}
}

// gauges is the reporter's once-a-second look while requests flow: the
// requests in flight, and the tables' use.
func (p *proxy) gauges() map[string]int {
	p.sampleTables()
	return p.wakeGauges(p.rc.inflight()) // round 11a: plus the requests the hub holds
}

// markFull remembers that a zone's table was full.
func (z *zoneLog) markFull(zone string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.full == nil {
		z.full = map[string]bool{}
	}
	z.full[zone] = true
}

// takeFull returns the zones whose table was full since the last call.
func (z *zoneLog) takeFull() []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	var out []string
	for _, n := range zoneNames {
		if z.full[n] {
			out = append(out, n)
		}
	}
	clear(z.full)
	return out
}

// fullTables names the zones whose stick table was full at any time since the
// previous call, this moment included.
func (p *proxy) fullTables() []string {
	p.sampleTables()
	return p.zones.takeFull()
}

// tableUse reads "# table: st_busy, type: string, size:4096, used:12".
func tableUse(head string) (name string, size, used int) {
	for _, f := range strings.Split(head, ",") {
		f = strings.TrimSpace(f)
		switch {
		case strings.HasPrefix(f, "# table: "):
			name = strings.TrimPrefix(f, "# table: ")
		case strings.HasPrefix(f, "size:"):
			size, _ = strconv.Atoi(strings.TrimPrefix(f, "size:"))
		case strings.HasPrefix(f, "used:"):
			used, _ = strconv.Atoi(strings.TrimPrefix(f, "used:"))
		}
	}
	return name, size, used
}

// limitStatus adds the round 15f-2 counters to a status answer. ZonesFull names
// every zone that is full now or refused a tracking since the last status call
// (then cleared). Evictions counts the requests no entry could be made for
// (HAProxy has no counter of the entries it purges itself).
func (p *proxy) limitStatus(st *sdk.ProxyStatus) {
	st.ReloadsLastHour = p.reloads.lastHour(time.Now())
	if !st.Running {
		return
	}
	s := p.readLua()
	st.ScriptFailures, st.CookieLinesRemoved, st.CookieFilterFailed = s.Fail, s.CookieRemoved, s.CookieFailed
	st.ZonesFull = p.fullTables()
	refused, total := p.zones.take(p)
	for _, n := range refused {
		if !slices.Contains(st.ZonesFull, n) {
			st.ZonesFull = append(st.ZonesFull, n)
		}
	}
	slices.SortFunc(st.ZonesFull, func(a, b string) int { return slices.Index(zoneNames, a) - slices.Index(zoneNames, b) })
	st.Evictions = total
}
