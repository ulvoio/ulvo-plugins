package sdktest

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The conformance group "traffic" (round 15d): the counters of the requests
// call are exact, whatever the line bucket does. It runs against the real
// plugin, which counts in its adapter from every line it reads; the fake core
// keeps the totals of the counter lines (proxytraffic.go).

// RunProxyTraffic runs the group "traffic" alone.
func RunProxyTraffic(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyTrafficCases)
}

// ProxyTrafficCases lists the names of the cases of the group "traffic".
func ProxyTrafficCases() []string { return caseNames(proxyTrafficCases) }

var proxyTrafficCases = []pcase{
	{"traffic_exact_counts_900_paced_over_a_second", caseTrafficExact},
	{"traffic_burst_of_900_counts_within_the_loss", caseTrafficBurst},
	{"traffic_latency_buckets_and_in_flight", caseTrafficLatency},
	{"traffic_unknown_host_counted_as_unrouted", caseTrafficUnrouted},
}

func sumOf(v []uint64) (n uint64) {
	for _, x := range v {
		n += x
	}
	return
}

// statusBackend answers the status the path names: /s/404 answers 404, with a
// body of 100 bytes.
func statusBackend(t *testing.T, name string) *backend {
	return newBackend(t, name, func(w http.ResponseWriter, r *http.Request) {
		code := 200
		if rest, ok := strings.CutPrefix(r.URL.Path, "/s/"); ok {
			if n, err := strconv.Atoi(rest); err == nil {
				code = n
			}
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, strings.Repeat("x", 100))
	})
}

// caseTrafficExact: 900 requests paced evenly over one second are counted
// exactly, and no log line is lost on the way.
func caseTrafficExact(t *testing.T, f *pfx) {
	b1, b2, dead := statusBackend(t, "one"), statusBackend(t, "two"), statusBackend(t, "dead")
	_ = dead.ln.Close()
	f.apply(f.table(nil,
		rt("r-t", "app.example.com", "/", b1, dead, b2),
		rt("r-none", "none.example.com", "/")))

	base, _ := f.core.ProxyCounters()
	const total, workers = 900, 30
	codes := []int{200, 200, 200, 200, 200, 200, 404, 500, 302, 503}
	var mu sync.Mutex
	got := make([]uint64, sdk.StatusClasses)
	var wg sync.WaitGroup
	c := f.client(false)
	started := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < total; i += workers {
				// request i is due at i/900 of a second: the log datagram queue
				// of the proxy (about 150 lines) is never overrun.
				time.Sleep(time.Until(started.Add(time.Second * time.Duration(i) / total)))
				a, err := f.do(c, "GET", "http", "app.example.com", "/s/"+strconv.Itoa(codes[i%len(codes)]), nil, nil)
				if err != nil {
					t.Errorf("request %d: %v", i, err)
					return
				}
				mu.Lock()
				got[a.StatusCode/100-1]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for i := 0; i < 5; i++ {
		if a := f.get("http", "none.example.com", "/", nil); a.StatusCode != 503 {
			t.Fatalf("a route with no replica: want 503, got %d", a.StatusCode)
		}
	}

	waitUntil(t, 20*time.Second, "the counters of both routes to reach the requests made", func() bool {
		rc, ok := f.core.RouteCounters("r-t")
		rn, okn := f.core.RouteCounters("r-none")
		return ok && okn && sumOf(rc.Status) >= total && sumOf(rn.Status) >= 5
	})
	elapsed := time.Since(started)
	rc, _ := f.core.RouteCounters("r-t")
	for i := range got {
		if rc.Status[i] != got[i] {
			t.Errorf("status classes counted %v, the client saw %v", rc.Status, got)
			break
		}
	}
	if sumOf(rc.Latency) != total {
		t.Errorf("latency buckets add up to %d, want %d", sumOf(rc.Latency), total)
	}
	if rc.BytesOut < total*100 || rc.BytesIn == 0 {
		t.Errorf("bytes in %d out %d: want out at least %d and some in", rc.BytesIn, rc.BytesOut, total*100)
	}
	if rc.ByProxy != 0 {
		t.Errorf("by_proxy %d, want 0: a replica answered every request", rc.ByProxy)
	}
	var reqs, e5 uint64
	for addr, v := range rc.Backends {
		if addr != b1.addr && addr != b2.addr {
			t.Errorf("a backend that is not a replica that answered: %s", addr)
		}
		reqs += v[0]
		e5 += v[1]
	}
	if reqs != total || e5 != got[4] || rc.Backends[b1.addr][0] == 0 || rc.Backends[b2.addr][0] == 0 {
		t.Errorf("replicas %v: want requests adding up to %d, 5xx to %d and both live ones used", rc.Backends, total, got[4])
	}
	// Every request is counted; a line is sent on only within the bucket, and
	// the rest is counted as skipped.
	lines := uint64(len(f.core.ProxyLines("r-t")))
	if lines+rc.LinesSkipped != total {
		t.Errorf("%d lines sent and %d skipped, want %d together", lines, rc.LinesSkipped, total)
	}
	if bound := uint64(sdk.LineBurst + sdk.LineRate*(int(elapsed.Seconds())+2)); lines > bound {
		t.Errorf("%d lines sent in %s, the bucket allows %d", lines, elapsed.Round(time.Millisecond), bound)
	}

	rn, _ := f.core.RouteCounters("r-none")
	if rn.ByProxy != 5 || rn.Status[4] != 5 || len(rn.Backends) != 0 {
		t.Errorf("route with no replica: by_proxy %d, 5xx %d, backends %v; want 5, 5 and none", rn.ByProxy, rn.Status[4], rn.Backends)
	}
	waitUntil(t, 10*time.Second, "the proxy line to count every line read", func() bool {
		p, ok := f.core.ProxyCounters()
		return ok && p.LinesRead >= total+5
	})
	p, _ := f.core.ProxyCounters()
	if p.LinesLost != base.LinesLost {
		t.Errorf("lines_lost %d after %d, want it unchanged", p.LinesLost, base.LinesLost)
	}
	if v := f.core.CounterViolations(); len(v) != 0 {
		t.Errorf("counter lines broke the rules: %v", v)
	}
	if n := f.core.ProxyDropped(); n != 0 {
		t.Errorf("the core dropped %d lines", n)
	}
}

// caseTrafficBurst: 900 requests as fast as the client can send them may
// overrun the proxy's log datagram queue (the kernel's net.unix.max_dgram_qlen,
// about 150 lines), so lines are lost. The proxy's own count of requests still
// covers all of them, and what is lost is reported in lines_lost.
func caseTrafficBurst(t *testing.T, f *pfx) {
	b := statusBackend(t, "one")
	f.apply(f.table(nil, rt("r-t", "app.example.com", "/", b)))
	// The probes of the fixture are requests too: take the base when it is quiet.
	var base sdk.ProxyCounters
	waitUntil(t, 20*time.Second, "the counters of the proxy to be quiet", func() bool {
		p1, ok := f.core.ProxyCounters()
		time.Sleep(1500 * time.Millisecond)
		p2, _ := f.core.ProxyCounters()
		base = p2
		return ok && p1.LinesRead == p2.LinesRead
	})
	const total, workers = 900, 30
	c := f.client(false)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < total; i += workers {
				if _, err := f.do(c, "GET", "http", "app.example.com", "/s/200", nil, nil); err != nil {
					t.Errorf("request %d: %v", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	// Quiet again: the last lines and the proxy's numbers have arrived.
	var p sdk.ProxyCounters
	waitUntil(t, 30*time.Second, "the counters to settle after the burst", func() bool {
		p1, ok := f.core.ProxyCounters()
		time.Sleep(1500 * time.Millisecond)
		p, _ = f.core.ProxyCounters()
		// a proxy that cannot say reports 0 (protocol: proxy_requests)
		return ok && p1.LinesRead == p.LinesRead && (p.ProxyRequests == 0 || p.ProxyRequests >= base.ProxyRequests+total)
	})
	// The proxy's own requests: all 900, plus the lines it makes with no
	// request in them. HAProxy logs a CR 400 line and counts one request for a
	// connection that was closed without a request; the client opened at most
	// one connection for each worker (30), and a few more for a retry.
	const slack = workers + 10
	if p.ProxyRequests != 0 {
		if grew := p.ProxyRequests - base.ProxyRequests; grew < total || grew > total+slack {
			t.Errorf("proxy_requests grew by %d, want %d to %d", grew, total, total+slack)
		}
	}
	rc, _ := f.core.RouteCounters("r-t")
	counted := sumOf(rc.Status)
	lost := p.LinesLost - base.LinesLost
	if counted > total {
		t.Errorf("the route counted %d requests, only %d were made", counted, total)
	}
	if strings.Contains(f.core.opts.Manifest.Name, "haproxy") {
		// HAProxy's count of lost log datagrams includes lines that are not
		// request lines (the early ones of a connection), so it is no bound for
		// the route's lines: only that something was counted.
		if counted == 0 {
			t.Errorf("the route counted no request")
		}
	} else if counted+lost < total {
		// nginx warns for each datagram it fails to send: the missing requests
		// are all in lines_lost.
		t.Errorf("the route counted %d requests and lines_lost grew by %d: %d are unaccounted for", counted, lost, total-counted-lost)
	}
	if v := f.core.CounterViolations(); len(v) != 0 {
		t.Errorf("counter lines broke the rules: %v", v)
	}
}

func caseTrafficLatency(t *testing.T, f *pfx) {
	slow := newBackend(t, "slow", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(1200 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "ok")
	})
	f.apply(f.table(nil, rt("r-l", "app.example.com", "/", slow)))
	const nSlow, nFast = 6, 20
	var wg sync.WaitGroup
	for i := 0; i < nSlow; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.get("http", "app.example.com", "/slow", nil)
		}()
	}
	waitUntil(t, 10*time.Second, "a gauge above 0 while the slow requests are held", func() bool {
		for _, g := range f.core.ProxyGauges("r-l") {
			if g > 0 {
				return true
			}
		}
		return false
	})
	for i := 0; i < nFast; i++ {
		f.get("http", "app.example.com", "/fast", nil)
	}
	wg.Wait()
	waitUntil(t, 10*time.Second, "the counters to reach the requests made", func() bool {
		rc, ok := f.core.RouteCounters("r-l")
		return ok && sumOf(rc.Status) >= nSlow+nFast
	})
	rc, _ := f.core.RouteCounters("r-l")
	// 1.2 s lies above the 1 s bound and below 2.5 s: bucket 10 (0-based).
	if above, below := sumOf(rc.Latency[10:]), sumOf(rc.Latency[:10]); above != nSlow || below != nFast || rc.Latency[10] != nSlow {
		t.Errorf("latency %v: want %d requests in the bucket up to 2.5 s and %d below 1 s", rc.Latency, nSlow, nFast)
	}
	waitUntil(t, 10*time.Second, "the in-flight gauge to return to 0", func() bool {
		g := f.core.ProxyGauges("r-l")
		return len(g) > 0 && g[len(g)-1] == 0
	})
	if v := f.core.CounterViolations(); len(v) != 0 {
		t.Errorf("counter lines broke the rules: %v", v)
	}
}

func caseTrafficUnrouted(t *testing.T, f *pfx) {
	b := newBackend(t, "a", nil)
	f.apply(f.table(nil, rt("r-1", "app.example.com", "/", b)))
	// The probes of the fixture are unrouted too: take the base when it is quiet.
	var base sdk.ProxyCounters
	waitUntil(t, 20*time.Second, "the counters of the proxy to be quiet", func() bool {
		p1, ok := f.core.ProxyCounters()
		time.Sleep(1500 * time.Millisecond)
		p2, _ := f.core.ProxyCounters()
		base = p2
		return ok && p1.LinesRead == p2.LinesRead
	})
	const n = 40
	for i := 0; i < n; i++ {
		if a := f.get("http", "nope.example.com", "/"+strings.Repeat("p", i), nil); a.StatusCode != 404 {
			t.Fatalf("unknown host: want 404, got %d", a.StatusCode)
		}
	}
	waitUntil(t, 20*time.Second, "the unrouted counters to reach the requests made", func() bool {
		p, _ := f.core.ProxyCounters()
		return p.LinesRead >= base.LinesRead+n
	})
	p, _ := f.core.ProxyCounters()
	if p.LinesRead != base.LinesRead+n || p.Unrouted[3]-base.Unrouted[3] != n || sumOf(p.Unrouted)-sumOf(base.Unrouted) != n {
		t.Errorf("unrouted %v after %v, lines read %d after %d: want %d more 404s and nothing else", p.Unrouted, base.Unrouted, p.LinesRead, base.LinesRead, n)
	}
	// A proxy may report 0 bytes out for an answer it makes itself (HAProxy's
	// %B is 0 for them): the bytes in must grow, the bytes out must not fall.
	if p.UnroutedBytes[0] <= base.UnroutedBytes[0] || p.UnroutedBytes[1] < base.UnroutedBytes[1] {
		t.Errorf("unrouted bytes %v after %v: want bytes in to grow and bytes out not to fall", p.UnroutedBytes, base.UnroutedBytes)
	}
	if _, ok := f.core.RouteCounters("r-1"); ok && sumOf(mustCounters(f, "r-1").Status) != 0 {
		t.Errorf("a request for an unknown host was counted for a route")
	}
	if len(f.core.ProxyLines("")) != 0 || f.core.ProxyDropped() != 0 {
		t.Errorf("an unrouted request was sent on as a line (dropped by the core: %d)", f.core.ProxyDropped())
	}
	if v := f.core.CounterViolations(); len(v) != 0 {
		t.Errorf("counter lines broke the rules: %v", v)
	}
}

func mustCounters(f *pfx, id string) sdk.RouteCounters {
	rc, _ := f.core.RouteCounters(id)
	return rc
}
