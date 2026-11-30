package sdktest

import (
	"fmt"
	"slices"

	"github.com/podos-org/podos-plugins/sdk"
)

// The fake core's counters (protocol 0.2, PROTOCOL.md 13.11): it keeps the
// last cumulative totals of every counter line and of the proxy line, under
// the one epoch of the plugin, and writes down every rule the plugin broke.
// A real core adds the differences; the fake keeps the totals, which are the
// same numbers for a plugin that behaves.

type trafficState struct {
	epoch      string
	routes     map[string]sdk.RouteCounters
	proxy      *sdk.ProxyCounters
	counterLns int
	violations []string
}

func (s *trafficState) violate(format string, a ...any) {
	s.violations = append(s.violations, fmt.Sprintf(format, a...))
}

// takeCounters checks one counter or proxy line and keeps its totals; c.mu
// must be held.
func (c *Core) takeCounters(l sdk.ProxyLine) {
	s := &c.px.traffic
	s.counterLns++
	if l.Counters != nil {
		if !c.px.routes[l.ID] {
			c.px.dropped++
			return
		}
		rc := *l.Counters
		if len(rc.Status) != sdk.StatusClasses || len(rc.Latency) != sdk.LatencyBuckets {
			s.violate("route %s: %d classes and %d latency buckets", l.ID, len(rc.Status), len(rc.Latency))
			return
		}
		if old, ok := s.routes[l.ID]; ok {
			if fell(old.Status, rc.Status) || fell(old.Latency, rc.Latency) || rc.BytesIn < old.BytesIn || rc.BytesOut < old.BytesOut ||
				rc.ByProxy < old.ByProxy || rc.LinesSkipped < old.LinesSkipped {
				s.violate("route %s: a total fell within the epoch", l.ID)
			}
			for a, v := range old.Backends {
				if n, ok := rc.Backends[a]; ok && (n[0] < v[0] || n[1] < v[1]) {
					s.violate("route %s: backend %s fell within the epoch", l.ID, a)
				}
			}
		}
		if s.routes == nil {
			s.routes = map[string]sdk.RouteCounters{}
		}
		s.routes[l.ID] = rc
		return
	}
	p := *l.Proxy
	if n := len(p.Epoch); n < 1 || n > sdk.MaxEpochLen {
		s.violate("epoch of %d bytes", n)
	}
	for _, ch := range p.Epoch {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9') {
			s.violate("epoch %q has a character outside [a-z0-9]", p.Epoch)
			break
		}
	}
	if len(p.Unrouted) != sdk.StatusClasses || len(p.UnroutedBytes) != 2 {
		s.violate("proxy line: %d classes and %d byte numbers", len(p.Unrouted), len(p.UnroutedBytes))
		return
	}
	if s.epoch != "" && p.Epoch != s.epoch {
		s.violate("the epoch changed from %q to %q without a restart", s.epoch, p.Epoch)
	}
	s.epoch = p.Epoch
	if old := s.proxy; old != nil {
		if fell(old.Unrouted, p.Unrouted) || fell(old.UnroutedBytes, p.UnroutedBytes) || p.ConnectionsAccepted < old.ConnectionsAccepted ||
			p.ProxyRequests < old.ProxyRequests || p.LinesRead < old.LinesRead || p.LinesLost < old.LinesLost {
			s.violate("proxy line: a total fell within the epoch")
		}
	}
	s.proxy = &p
}

func fell(old, now []uint64) bool {
	for i := range old {
		if i < len(now) && now[i] < old[i] {
			return true
		}
	}
	return false
}

// RouteCounters returns the last totals the plugin sent for route id.
func (c *Core) RouteCounters(id string) (sdk.RouteCounters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rc, ok := c.px.traffic.routes[id]
	rc.Status, rc.Latency = slices.Clone(rc.Status), slices.Clone(rc.Latency)
	return rc, ok
}

// ProxyCounters returns the last proxy line of the plugin.
func (c *Core) ProxyCounters() (sdk.ProxyCounters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.px.traffic.proxy == nil {
		return sdk.ProxyCounters{}, false
	}
	return *c.px.traffic.proxy, true
}

// CounterLines is the number of counter and proxy lines received.
func (c *Core) CounterLines() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.px.traffic.counterLns
}

// CounterViolations lists the rules of the counter lines the plugin broke:
// a malformed line, a total that fell within the epoch, a changed epoch, a
// counter line after a request line in a call, a proxy line that is not the
// first line of its call.
func (c *Core) CounterViolations() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.px.traffic.violations)
}
