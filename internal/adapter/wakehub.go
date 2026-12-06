package adapter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/h1"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The wake hub (round 11a, scale to zero) is the one place where a proxy
// plugin parks requests of a route that has no running replica, asks the
// core to start one and releases the requests when it runs. It listens on a
// Unix socket in the plugin's directory; the proxy (nginx through a
// subrequest, HAProxy through a Lua action) asks it.
//
// HTTP contract, on <dir>/WakeSocket:
//
//	GET /wake?id=<route id>
//	  200  header Ulvo-Backend: <IP:port>   a replica runs; use this backend
//	  503  header Ulvo-Reason: wake_refused | wake_timeout | busy
//
// The address of the 200 answer is always the one of the hub's own applied
// table (Applied), never a word of the core's answer. "busy" means a park
// limit is reached (MaxParkedPerRoute, MaxParked, MaxParkedPerGroup).
const (
	// WakeSocket is the file name of the hub's socket in the plugin directory
	// (mode 0600).
	WakeSocket = "wake.sock"
	// HeaderBackend carries the backend address of a 200 answer.
	HeaderBackend = "Ulvo-Backend"
	// HeaderReason carries the reason of a 503 answer (the sdk.Reason* words
	// ReasonWakeRefused and ReasonWakeTimeout, or ReasonBusy).
	HeaderReason = "Ulvo-Reason"
	// MaxParkedPerRoute is the most requests parked for one route.
	MaxParkedPerRoute = 256
	// MaxParked is the most requests parked in all routes together.
	MaxParked = 512
	// MaxParkedPerGroup is the most requests parked for the routes of one
	// WakeRoute.Group (a project): no project may fill the shared places.
	MaxParkedPerGroup = 128

	maxWakeID = 128
)

// WakeRoute is what the hub needs to know of a route of the table in force.
type WakeRoute struct {
	Wake     bool     // the route may be parked (ProxyRoute.Wake)
	Seconds  int      // the wait, already resolved (never 0 when Wake)
	Backends []string // addresses of the running replicas, as the plugin dials them
	// Group is ProxyRoute.WakeGroup: opaque, only compared.
	Group string
}

// Waker is the core's wake call; *sdk.Client satisfies it.
type Waker interface {
	ProxyWake(ctx context.Context, id string) (sdk.ProxyWakeAnswer, error)
}

// wakeFlight is the one call to the core for a route; every parked request of
// the route waits on done.
type wakeFlight struct {
	done   chan struct{}
	ready  bool   // set before done is closed
	reason string // when not ready
}

// WakeHub parks requests and wakes routes.
type WakeHub struct {
	dir string
	w   Waker

	mu      sync.Mutex
	routes  map[string]WakeRoute
	flights map[string]*wakeFlight
	parked  map[string]int // by route id
	groups  map[string]int // by WakeRoute.Group
	total   int
	rr      int // the next backend of a route that has some
	// failed is the answer of a failed flight, kept FailedMemory per route and
	// answered without a flight or a call to the core. At most one entry per
	// route of the applied table (Applied drops the others).
	failed map[string]failedAnswer
	now    func() time.Time
}

// FailedMemory is how long a failed flight's answer (refused, timeout) is
// answered from memory.
const FailedMemory = 5 * time.Second

type failedAnswer struct {
	reason string
	until  time.Time
}

// NewWakeHub returns a hub whose socket will be <dir>/wake.sock, mode 0600.
func NewWakeHub(dir string, w Waker) *WakeHub {
	return &WakeHub{dir: dir, w: w, routes: map[string]WakeRoute{}, flights: map[string]*wakeFlight{},
		parked: map[string]int{}, groups: map[string]int{}, failed: map[string]failedAnswer{}, now: time.Now}
}

func sameWakeRoute(a, b WakeRoute) bool {
	return a.Wake == b.Wake && a.Seconds == b.Seconds && a.Group == b.Group && slices.Equal(a.Backends, b.Backends)
}

// Serve listens on the socket and answers until ctx ends.
func (h *WakeHub) Serve(ctx context.Context) error {
	path := filepath.Join(h.dir, WakeSocket)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		mode = 0o666 // a test started as root, with a worker of another user (as log.sock)
	}
	if err := os.Chmod(path, mode); err != nil {
		_ = ln.Close()
		return err
	}
	// The project's own small HTTP/1.1 (internal/h1), not net/http: the adapter
	// does not link crypto/tls and HTTP/2 for a socket of local processes.
	// MaxBody 1: the request has no body (a longer one is refused below).
	srv := &h1.Server{Handler: h.handle, HeaderTimeout: 5 * time.Second, BodyTimeout: 5 * time.Second, MaxBody: 1}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, h1.ErrServerClosed) {
		return err
	}
	return nil
}

// Applied is called by a plugin after it applied a table: routes by route
// id. Parked requests of a route that is gone are released with wake_refused.
// A route that is still there without the mark and without a backend keeps
// its flight: a table applied while the service starts may say exactly that
// (the service is no longer asleep and not yet ready), and the one call to the
// core, which is bounded by the route's wait, is what answers the requests.
func (h *WakeHub) Applied(routes map[string]WakeRoute) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.failed {
		// a remembered answer stands only while its route is the same one and
		// still has no backend
		if r, ok := routes[id]; !ok || len(r.Backends) > 0 || !sameWakeRoute(h.routes[id], r) {
			delete(h.failed, id)
		}
	}
	h.routes = routes
	for id, f := range h.flights {
		if _, ok := routes[id]; ok {
			continue
		}
		h.finish(id, f, false, sdk.ReasonWakeRefused)
	}
}

// Parked is the number of requests now parked for the route id.
func (h *WakeHub) Parked(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.parked[id]
}

// finish ends the flight of id (the lock is held).
func (h *WakeHub) finish(id string, f *wakeFlight, ready bool, reason string) {
	select {
	case <-f.done:
		return
	default:
	}
	f.ready, f.reason = ready, reason
	close(f.done)
	if h.flights[id] == f {
		delete(h.flights, id)
	}
}

// ValidWakeID is true for a route id the hub and the proxies accept: letters,
// digits and - _ . up to 128 bytes, so that it is safe in a URL and in a map.
func ValidWakeID(id string) bool {
	if id == "" || len(id) > maxWakeID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func refuse(w *h1.ResponseWriter, reason string) {
	w.Header().Set(HeaderReason, reason)
	w.Send(503, nil)
}

// backendLocked is an address of the applied table for id, or "". Only an
// IP:port literal leaves the hub (the lock is held).
func (h *WakeHub) backendLocked(id string) string {
	r := h.routes[id]
	for range r.Backends {
		b := r.Backends[h.rr%len(r.Backends)]
		h.rr++
		if _, err := netip.ParseAddrPort(b); err == nil {
			return b
		}
	}
	return ""
}

func (h *WakeHub) handle(w *h1.ResponseWriter, req *h1.Request) {
	q, _ := url.ParseQuery(req.Query)
	id := q.Get("id")
	if req.Method != "GET" || req.Path != "/wake" || req.BodyErr != nil || len(req.Body) > 0 || !ValidWakeID(id) {
		refuse(w, sdk.ReasonWakeRefused)
		return
	}
	h.mu.Lock()
	r, ok := h.routes[id]
	if !ok {
		h.mu.Unlock()
		refuse(w, sdk.ReasonWakeRefused)
		return
	}
	if len(r.Backends) > 0 {
		b := h.backendLocked(id)
		h.mu.Unlock()
		answerBackend(w, b)
		return
	}
	f := h.flights[id]
	if !r.Wake && f == nil {
		h.mu.Unlock()
		refuse(w, sdk.ReasonWakeRefused)
		return
	}
	// Without the mark but with a flight: a table applied while the service
	// starts (see Applied). The request joins the flight like the others.
	if m, ok := h.failed[id]; ok {
		if h.now().Before(m.until) {
			h.mu.Unlock()
			refuse(w, m.reason)
			return
		}
		delete(h.failed, id)
	}
	if h.parked[id] >= MaxParkedPerRoute || h.total >= MaxParked || (r.Group != "" && h.groups[r.Group] >= MaxParkedPerGroup) {
		h.mu.Unlock()
		refuse(w, sdk.ReasonBusy)
		return
	}
	if f == nil {
		f = &wakeFlight{done: make(chan struct{})}
		h.flights[id] = f
		go h.call(id, f, r.Seconds)
	}
	group := r.Group
	h.parked[id]++
	h.total++
	if group != "" {
		h.groups[group]++
	}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.parked[id]--; h.parked[id] <= 0 {
			delete(h.parked, id)
		}
		h.total--
		if group != "" {
			if h.groups[group]--; h.groups[group] <= 0 {
				delete(h.groups, group)
			}
		}
		h.mu.Unlock()
	}()

	select {
	case <-f.done:
	case <-req.Context().Done():
		return // the visitor left: the place is freed, the wake goes on
	}
	h.mu.Lock()
	ready, reason := f.ready, f.reason
	b := ""
	if ready {
		b = h.backendLocked(id)
	}
	h.mu.Unlock()
	if !ready {
		refuse(w, reason)
		return
	}
	answerBackend(w, b)
}

func answerBackend(w *h1.ResponseWriter, b string) {
	if b == "" {
		// the core says ready, the applied table has no backend: never an
		// address from anywhere else
		refuse(w, sdk.ReasonWakeRefused)
		return
	}
	w.Header().Set(HeaderBackend, b)
	w.Send(200, nil)
}

// call asks the core once for the flight; it does not depend on any request.
func (h *WakeHub) call(id string, f *wakeFlight, seconds int) {
	if seconds <= 0 {
		seconds = sdk.DefaultWakeSeconds
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second+2*time.Second)
	defer cancel()
	ans, err := h.w.ProxyWake(ctx, id)
	ready, reason := ans.Ready && err == nil, sdk.ReasonWakeRefused
	switch {
	case err != nil:
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = sdk.ReasonWakeTimeout
		}
	case ans.Reason == sdk.ReasonWakeTimeout:
		reason = sdk.ReasonWakeTimeout
	}
	h.mu.Lock()
	// remembered only while this flight is still the route's (Applied ends the
	// flight of a route that is gone, and that is not a failure of the core)
	if _, ok := h.routes[id]; ok && !ready && h.flights[id] == f {
		h.failed[id] = failedAnswer{reason: reason, until: h.now().Add(FailedMemory)}
	}
	h.finish(id, f, ready, reason)
	h.mu.Unlock()
}
