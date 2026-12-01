package adapter

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/podos-org/podos-plugins/sdk"
)

// ScriptFailMarks are the fixed markers a plugin's script logs when a step
// throws (round 15f-2, design [S13]): the marker and the step's name, never
// the text of the exception.
var ScriptFailMarks = []string{"podos-js-fail ", "podos-lua-fail "}

// StatusCounters are the round 15f-2 counters of the status answer
// (sdk.ProxyStatus): one per plugin, safe for concurrent use. A plugin feeds
// it from its stderr lines (Scan) and its own checks, and calls Fill in its
// status hook.
type StatusCounters struct {
	evictions       atomic.Int64
	cookieRemoved   atomic.Int64
	cookieFailed    atomic.Int64
	scriptFailures  atomic.Int64
	reloadsLastHour atomic.Int64

	mu   sync.Mutex
	full []string
}

// Scan counts a stderr line that holds a fixed script failure marker and
// reports whether it did. The line is not kept.
func (c *StatusCounters) Scan(line string) bool {
	for _, m := range ScriptFailMarks {
		if strings.Contains(line, m) {
			c.scriptFailures.Add(1)
			return true
		}
	}
	return false
}

// ScriptFailure counts one failed script step.
func (c *StatusCounters) ScriptFailure() { c.scriptFailures.Add(1) }

// Evictions adds n counters evicted from a full table.
func (c *StatusCounters) Evictions(n int64) { c.evictions.Add(n) }

// CookieLinesRemoved adds n Set-Cookie lines removed for want of a parse.
func (c *StatusCounters) CookieLinesRemoved(n int64) { c.cookieRemoved.Add(n) }

// CookieFilterFailed adds n answers whose Set-Cookie lines were all removed.
func (c *StatusCounters) CookieFilterFailed(n int64) { c.cookieFailed.Add(n) }

// SetReloadsLastHour sets the number of reloads of the last hour (HAProxy).
func (c *StatusCounters) SetReloadsLastHour(n int) { c.reloadsLastHour.Store(int64(n)) }

// SetZonesFull sets the names of the tables that were full, refused or evicted
// an entry at any time since the previous status call (PROTOCOL 13.13: sticky,
// so a table that filled and drained between two calls is still named). The
// caller keeps the marks and clears them after the call that reported them; Fill
// only copies what was set.
func (c *StatusCounters) SetZonesFull(names ...string) {
	s := slices.Clone(names)
	slices.Sort(s)
	c.mu.Lock()
	c.full = slices.Compact(s)
	c.mu.Unlock()
}

// Fill writes the counters into a status answer. Counters at zero stay
// omitted on the wire (the fields are omitempty).
func (c *StatusCounters) Fill(st *sdk.ProxyStatus) {
	st.Evictions = c.evictions.Load()
	st.CookieLinesRemoved = c.cookieRemoved.Load()
	st.CookieFilterFailed = c.cookieFailed.Load()
	st.ScriptFailures = c.scriptFailures.Load()
	st.ReloadsLastHour = int(c.reloadsLastHour.Load())
	c.mu.Lock()
	st.ZonesFull = slices.Clone(c.full)
	c.mu.Unlock()
}
