// Command proxy-nginx is the adapter of the nginx proxy plugin: process 1 of
// its container. It writes the fixed nginx.conf, starts nginx on the sockets
// the core hands over, and keeps the routes, replicas and certificates in
// nginx's njs dictionaries over a Unix socket, with no reload.
package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

const (
	pluginName    = "proxy-nginx" // equals ulvo-plugin.toml
	pluginVersion = "0.1.0"
)

//go:embed route.js
var routeSrc []byte

// routeJS is the script nginx runs: routeSrc, with the hooks of a test build
// put in (testhooks_on.go); a product build runs routeSrc as it is.
var routeJS = hookedRouteJS(routeSrc)

// features are the features of protocol 0.4 this plugin implements; the
// manifest's [proxy] features lists the same names (a test holds them equal).
// The six of round 15f-2 are all declared: the trials N4a, N4b, N4c, N4e and
// N4f of the design passed on nginx 1.30.8 (docs/design/stage-15-trial).
var features = []string{sdk.FeatureExact, sdk.FeatureRewrite, sdk.FeatureAnswer, sdk.FeatureResponseHeaders, sdk.FeatureAddress, sdk.FeatureGuard,
	sdk.FeaturePassword, sdk.FeatureRate, sdk.FeatureMaxRequests, sdk.FeatureCookies, sdk.FeatureRequestHeaders, sdk.FeatureLongTimeout, sdk.FeatureWeights, sdk.FeatureEdge, sdk.FeatureLock, sdk.FeatureConsole, sdk.FeatureWake}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// The adapter has a budget of 8 MiB: collect early. (A memory limit made the
	// collector run all the time: 0.5 tick a second at rest.)
	debug.SetGCPercent(25)
	// No core file from the adapter or from nginx (master and workers inherit
	// the limit): their memory holds password keys, hashes and Authorization
	// headers. worker_rlimit_core 0 in the configuration is the second guard.
	if err := adapter.NoCoreDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "plugin: cannot set RLIMIT_CORE to 0:", err)
	}
	dir := env("ULVO_PROXY_DIR", "/run/ulvo-proxy")
	p, err := newProxy(dir, env("ULVO_PROXY_BIN", "/usr/sbin/nginx"),
		env("ULVO_PROXY_JS_MODULE", "/usr/lib/nginx/modules/ngx_http_js_module.so"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "plugin:", err)
		os.Exit(1)
	}
	sdk.Main(sdk.Plugin{Name: pluginName, Version: pluginVersion, ExtensionPoints: []string{sdk.ExtProxy}, Features: features, Proxy: p})
	p.shutdown() // SIGTERM: SIGQUIT to nginx and wait
}

type proxy struct {
	dir, module string
	log         *slog.Logger
	n           *nginx
	ctl         ctlAPI            // nil: n; a test's own control socket
	rep         *adapter.Reporter // its Meter counts every request line (15d)
	stop        chan struct{}
	hub         *adapter.WakeHub           // parks the requests of a sleeping route (round 11a)
	wakeCli     atomic.Pointer[sdk.Client] // the core's client for the hub, set by Apply (no p.mu: a wake must not wait for an Apply)
	firstReady  chan struct{}
	readyOnce   sync.Once
	trimmed     sync.Once

	mu      sync.Mutex
	started bool
	cli     *sdk.Client
	conf    string
	ls      []listenSpec
	have    state
	want    state
	ids     []string
	gen     uint64
	table   sdk.ProxyTable // the table last applied: the Meter's keys again when a push fails
	// round 15f-2
	authFailed []string      // ids of the password records the last push could not write
	lastPIDs   []int         // the worker pids reap last posted (reapLoop only)
	reapNow    chan struct{} // a worker died: reap at once
	routes     int
	backends   int
	lastErr    string
}

func newProxy(dir, bin, module string) (*proxy, error) {
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o700); err != nil {
		return nil, err
	}
	// One user in the container: the directory is private. Started as root
	// (a test), nginx's worker is another user and needs to pass through.
	mode := os.FileMode(0o700)
	if os.Geteuid() == 0 {
		mode = 0o711
	}
	if err := os.Chmod(dir, mode); err != nil {
		return nil, err
	}
	p := &proxy{dir: dir, module: module, log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		n: newNginx(bin, dir), stop: make(chan struct{}), firstReady: make(chan struct{}), have: newState()}
	p.n.readVersion()
	if err := os.WriteFile(filepath.Join(dir, "route.js"), routeJS, 0o600); err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, "log.sock")
	_ = os.Remove(sock)
	pc, err := net.ListenPacket("unixgram", sock)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		_ = os.Chmod(sock, 0o666)
	}
	// No SO_RCVBUF here: it has no effect on a Unix datagram socket (measured);
	// the queue is the sender's SO_SNDBUF and net.unix.max_dgram_qlen. nginx
	// warns in its error log once for each log line it lost.
	p.rep = adapter.NewReporter(p.log, p.n.gauges, func() *sdk.Client {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.cli
	})
	st := &ownStats{get: p.n.get, calls: p.n.ctlCalls.Load, lost: p.n.logLost.Load}
	p.rep.Meter().SetOwn(st.read)
	p.n.busy = p.rep.Wake
	p.reapNow = make(chan struct{}, 1)
	p.n.workerDied = func() {
		select {
		case p.reapNow <- struct{}{}:
		default:
		}
	}
	p.hub = adapter.NewWakeHub(dir, hubWaker{p})
	hubCtx, hubStop := context.WithCancel(context.Background())
	go func() { <-p.stop; hubStop() }()
	go func() {
		if err := p.hub.Serve(hubCtx); err != nil {
			p.log.Error("wake hub", "error", err.Error())
		}
	}()
	go p.reapLoop()
	adapter.StartReaper(&p.n.startMu, func() int { return int(p.n.pid.Load()) })
	go p.rep.Read(pc)
	go p.rep.Pump(p.stop)
	return p, nil
}

// listenSpecs reads where the handed-over sockets are bound, so that the
// configuration names exactly those addresses.
func listenSpecs(ctx context.Context) ([]listenSpec, []*os.File, error) {
	ls, err := sdk.Listeners(ctx)
	if err != nil {
		return nil, nil, err
	}
	var specs []listenSpec
	files := make([]*os.File, 2, 3)
	for _, l := range ls {
		if err := adapter.CheckPlainTCP(l.File); err != nil {
			return nil, nil, err
		}
		fl, err := net.FileListener(l.File)
		if err != nil {
			return nil, nil, err
		}
		ap, err := netip.ParseAddrPort(fl.Addr().String())
		_ = fl.Close()
		if err != nil {
			return nil, nil, err
		}
		switch l.Name {
		case "http":
			files[0] = l.File
			specs = append(specs, listenSpec{Addr: ap})
		case "https":
			files[1] = l.File
			specs = append(specs, listenSpec{Addr: ap, TLS: true})
		case sdk.ListenerEdge:
			files = append(files, l.File)
			specs = append(specs, listenSpec{Addr: ap, Edge: true})
		}
	}
	if files[0] == nil || files[1] == nil {
		return nil, nil, errors.New("the core did not hand over both http and https")
	}
	return specs, files, nil
}

func writeAtomic(path, text string) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (p *proxy) Apply(ctx context.Context, t sdk.ProxyTable) (sdk.ProxyApplied, error) {
	// A rule field the adapter refuses closes that route only; a table that sets
	// the visitor address header with address rules is refused whole.
	split, err := adapter.SplitRulesWith(t, features)
	if err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
	}
	w, ids, held, err := wanted(split.Table)
	if err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
	}
	refused := append(split.Refused, held...)
	ruleRoutes := loadedRuleRoutes(split, held)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cli = sdk.ClientFrom(ctx)
	p.wakeCli.Store(p.cli)
	if !p.started {
		ls, files, err := listenSpecs(ctx)
		if err != nil {
			return sdk.ProxyApplied{}, err
		}
		cp, err := confFor(p.dir, p.module, ls, t)
		if err != nil {
			return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
		}
		p.ls, p.conf = ls, cp.text()
		if err := writeAtomic(filepath.Join(p.dir, "nginx.conf"), p.conf); err != nil {
			return sdk.ProxyApplied{}, err
		}
		p.n.files = files
		p.started = true
		go p.n.supervise(p.stop, func() {}, p.ready, func(e error) {
			p.mu.Lock()
			p.lastErr = e.Error()
			p.mu.Unlock()
			p.log.Error("nginx", "error", e.Error())
		})
		p.mu.Unlock()
		select {
		case <-p.firstReady:
		case <-time.After(20 * time.Second):
		case <-ctx.Done():
		}
		p.mu.Lock()
		if p.n.pid.Load() == 0 {
			return sdk.ProxyApplied{}, errors.New("nginx is not running: " + p.lastErr)
		}
	} else {
		cp, err := confFor(p.dir, p.module, p.ls, t)
		if err != nil {
			return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
		}
		if txt := cp.text(); txt != p.conf {
			if err := writeAtomic(filepath.Join(p.dir, "nginx.conf"), txt); err != nil {
				return sdk.ProxyApplied{}, err
			}
			p.conf = txt
			p.n.signal(syscall.SIGHUP)
			p.log.Info("configuration changed, nginx reloads")
		}
	}
	began := time.Now()
	// nginx takes the new table with the push: the Meter counts by its keys
	// from here (S7), and by the old table's again when the push fails.
	oldTable := p.table
	p.rep.Meter().SetTable(t)
	if err := p.push(ctx, w, ids, t.Generation); err != nil {
		p.rep.Meter().SetTable(oldTable)
		return sdk.ProxyApplied{}, err
	}
	// A record that could not be written was deleted: the routes that name it
	// answer 503 and are listed, by route, with the reason of the protocol.
	nw := p.authNotWritten(split.Table)
	refused = append(refused, nw...)
	refused = append(refused, p.authRecordsRefused(split.Table)...)
	ruleRoutes -= len(nw) // they have a password, so they were counted: they are not loaded
	p.log.Info("table applied", "generation", t.Generation, "routes", len(t.Routes), "rule_routes", ruleRoutes, "refused", len(refused), "ms", time.Since(began).Milliseconds())
	p.want, p.ids, p.gen, p.table = w, ids, t.Generation, t
	if p.hub != nil { // a test builds a proxy with no hub
		p.hub.Applied(wakeRoutes(t))
	}
	// The start (certificates, the first table, TLS in the client) leaves
	// heap that is not needed again: give it back once, at the first apply.
	p.trimmed.Do(func() { go debug.FreeOSMemory() })
	p.routes, p.backends = len(t.Routes), countBackends(t)
	return sdk.ProxyApplied{Generation: t.Generation, RuleRoutes: ruleRoutes, Refused: refused}, nil
}

// hubWaker is the core's wake call for the hub, with the client the last Apply
// brought.
type hubWaker struct{ p *proxy }

func (h hubWaker) ProxyWake(ctx context.Context, id string) (sdk.ProxyWakeAnswer, error) {
	c := h.p.wakeCli.Load()
	if c == nil {
		return sdk.ProxyWakeAnswer{}, errors.New("no table applied yet")
	}
	return c.ProxyWake(ctx, id)
}

// wakeRoutes is what the hub knows of the table in force: the routes that may
// be woken, and the addresses of every route that has some. A route that
// goes to the daemon is not woken.
func wakeRoutes(t sdk.ProxyTable) map[string]adapter.WakeRoute {
	m := map[string]adapter.WakeRoute{}
	for _, rt := range t.Routes {
		if rt.ToDaemon != "" || !adapter.ValidWakeID(rt.ID) {
			continue
		}
		wr := adapter.WakeRoute{Wake: rt.Wake, Seconds: rt.WakeSeconds, Group: rt.WakeGroup}
		if wr.Seconds <= 0 {
			wr.Seconds = sdk.DefaultWakeSeconds
		}
		wr.Seconds = min(wr.Seconds, maxWakeSeconds)
		for _, b := range rt.Backends {
			wr.Backends = append(wr.Backends, b.Addr)
		}
		if wr.Wake || len(wr.Backends) > 0 {
			m[rt.ID] = wr
		}
	}
	return m
}

func (p *proxy) ready() {
	p.mu.Lock()
	loaded := true
	if p.want != nil && p.cli != nil {
		p.have = newState()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := p.push(ctx, p.want, p.ids, p.gen); err != nil {
			loaded = false
			p.lastErr = err.Error()
			p.log.Error("table not loaded after a start", "error", err.Error())
		}
		cancel()
	}
	if loaded {
		// nginx answers again and holds the table: the error of the exit
		// before is over.
		p.lastErr = ""
	}
	p.mu.Unlock()
	p.readyOnce.Do(func() { close(p.firstReady) })
}

func (p *proxy) shutdown() {
	close(p.stop)
	p.n.quit()
}

func (p *proxy) Status(ctx context.Context) (sdk.ProxyStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rep.Wake() // the gauges are looked at when the core asks
	w, o := p.n.workers()
	st := sdk.ProxyStatus{Running: p.n.pid.Load() != 0, Software: "nginx", SoftwareVersion: p.n.version, Generation: p.gen,
		Since: p.n.since, Routes: p.routes, Backends: p.backends, Workers: w, OldWorkers: o, LastError: p.lastErr}
	p.statusCounters(&st)
	return st, nil
}
