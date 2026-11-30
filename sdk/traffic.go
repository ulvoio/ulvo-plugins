package sdk

// The counter line and the proxy line of the requests call (protocol 0.2,
// PROTOCOL.md section 13.11; docs of round 15d). Both are additive: a
// ProxyLine has Counters or Proxy set instead of Method or InFlight. All
// numbers are cumulative since the adapter started, non-negative integers.
// The core mirrors the types in internal/plugin/proxywire.

// Fixed sizes of the arrays on the wire; the core refuses any other length.
const (
	StatusClasses  = 5  // 1xx to 5xx
	LatencyBuckets = 16 // LatencyBoundsMS and the bucket above the last bound
)

// LatencyBoundsMS are the 15 upper bounds, in milliseconds, of the first 15
// latency buckets; the 16th bucket holds what is above the last bound. A
// request goes into the first bucket whose bound is not below its duration
// (from the first byte of the request to the last byte of the response).
var LatencyBoundsMS = [LatencyBuckets - 1]float64{
	1, 2.5, 5, 10, 25, 50, 100, 250, 500,
	1000, 2500, 5000, 10000, 30000, 60000,
}

// The bucket of request lines that are sent on (not of the counters, which
// count every request): per route, so many lines a second and a burst. The
// core applies the same numbers on arrival.
const (
	LineRate  = 200 // lines a second per route
	LineBurst = 400
)

// Bounds of the counter and proxy lines.
const (
	// MaxEpochLen is the longest epoch; an epoch is 1 to 32 of [a-z0-9].
	MaxEpochLen = 32
	// MaxCounterLineBytes: a counter line larger than this is sent without
	// Backends. Counter and proxy lines go first in a call.
	MaxCounterLineBytes = 16 << 10
)

// RouteCounters is the "counters" of a line whose ID is a route's: the
// route's totals since the adapter started. It is sent only for a route whose
// totals changed.
type RouteCounters struct {
	// Status holds the counts of 1xx to 5xx (exactly StatusClasses numbers).
	Status []uint64 `json:"status"`
	// Latency holds the LatencyBuckets buckets.
	Latency  []uint64 `json:"latency"`
	BytesIn  uint64   `json:"bytes_in"`
	BytesOut uint64   `json:"bytes_out"`
	// ByProxy counts requests the proxy answered itself: no backend address
	// (no replica was chosen, or the route has none). A failed dial is not
	// one: the proxy logs the address it tried and the request counts as that
	// backend's 5xx.
	ByProxy uint64 `json:"by_proxy"`
	// LinesSkipped counts request lines of the route not sent because of the
	// line bucket (LineRate, LineBurst).
	LinesSkipped uint64 `json:"lines_skipped"`
	// Backends maps a replica address of the route to [requests, 5xx].
	// Omitted when the line would pass MaxCounterLineBytes.
	Backends map[string][2]uint64 `json:"backends,omitempty"`
}

// ProxyCounters is the "proxy" of the proxy line: the whole proxy, and the one
// epoch of the plugin (random, set when the adapter starts; the core takes a
// new epoch as a baseline from zero).
type ProxyCounters struct {
	Epoch string `json:"epoch"`
	// Unrouted holds the classes of requests no route took; UnroutedBytes is
	// [in, out]. The Host of such a request is never kept.
	Unrouted      []uint64 `json:"unrouted"`
	UnroutedBytes []uint64 `json:"unrouted_bytes"`
	// ConnectionsAccepted, ProxyRequests and LinesLost are the proxy's own
	// numbers (zero when the proxy does not report them). LinesRead is the
	// adapter's count of lines it read.
	ConnectionsAccepted uint64 `json:"connections_accepted"`
	ProxyRequests       uint64 `json:"proxy_requests"`
	LinesRead           uint64 `json:"lines_read"`
	LinesLost           uint64 `json:"lines_lost"`
	// LinesDropped counts request lines the adapter itself dropped (its
	// pending lines were full, a call failed); zero when it drops none.
	LinesDropped uint64 `json:"lines_dropped"`
}
