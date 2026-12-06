// Command proxy-haproxy is the adapter of the HAProxy proxy plugin: process 1
// of its container. It keeps the sockets the core hands over, writes the
// configuration, the maps and the certificates in its private memory-backed
// directory, starts `haproxy -db` on the sockets (no master process) and
// changes the running process over HAProxy's runtime socket; a change that
// socket cannot make ends in one reload from the files, with `-sf`.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

const (
	pluginName    = "proxy-haproxy" // equals ulvo-plugin.toml
	pluginVersion = "0.1.0"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// The adapter has a budget of a few MiB: collect early.
	debug.SetGCPercent(25)
	// No core file from the adapter or from HAProxy (it inherits the limit): the
	// script's memory holds password keys, hashes and Authorization values.
	if err := adapter.NoCoreDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "plugin: cannot set RLIMIT_CORE to 0:", err)
	}
	dir := env("ULVO_PROXY_DIR", "/run/ulvo-proxy")
	p, err := newProxy(dir, env("ULVO_PROXY_BIN", "/usr/local/sbin/haproxy"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "plugin:", err)
		os.Exit(1)
	}
	sdk.Main(sdk.Plugin{Name: pluginName, Version: pluginVersion, ExtensionPoints: []string{sdk.ExtProxy}, Features: features, Proxy: p})
	p.shutdown() // SIGTERM: a graceful end for every process, and wait
}

type proxy struct {
	l   layout // the files in force
	stg layout // the copy `haproxy -c` checks first
	log *slog.Logger
	h   *haproxy
	rc  rtClient
	rep *adapter.Reporter
	hub *adapter.WakeHub // round 11a: parks the requests of a sleeping route (wake.go)
	// own gives the reporter's Meter the proxy's own numbers (15d); the Meter
	// itself is rep.Meter(): the reporter calls Observe and Flush, SetTable is ours.
	own  *ownCounters
	stop chan struct{}

	op sync.Mutex // serializes applies, reloads and restarts (S2)

	mu      sync.Mutex // the fields Status and the reporter read
	cli     *sdk.Client
	gen     uint64
	routes  int
	backend int
	lastErr string
	wakeIDs []string // the routes of the table in force that may hold requests (round 11a)

	// only under op
	ls      []listenSpec
	table   sdk.ProxyTable // the table last applied: the Meter's keys again when an apply fails
	started bool           // a process was started at least once
	have    snapshot
	written snapshot
	dead    bool // a half-applied table may be served: no more applies

	// the servers that left the table but hold connections (leaving.go)
	leave      map[string]leavingServer
	leaveBe    map[string]bool // IDs of routes that left while a server was leaving: the backend waits (S6)
	leaveTimer *time.Timer
	leaveGen   uint64

	// round 15f-2 (status.go)
	reloads reloadLog
	luaBase luaStats // the Lua counters of the processes before the current one
	luaSeen luaStats // the last reading of the current process
	luaMu   sync.Mutex
	zones   zoneLog // the requests a stick table had no entry for
}

// startFilter turns the early line of a routed request (`http-request do-log`,
// status -1: the response is not known yet) into a wake of the pump; it is not
// a request line and goes no further.
type startFilter struct {
	net.PacketConn
	wake func()
}

var (
	earlyStatus = []byte(`"s":-1,`)
	earlyNoZ    = []byte(`"z":"-",`)  // txn.z is set after do-log: only the early line lacks it (HAProxy prints "-" for an unset variable); z stands in the prefix so a long path cannot cut it off
	noID        = []byte(`"id":"-",`) // HAProxy prints "-" for the unset txn.id
	noIDEmpty   = []byte(`"id":"",`)
)

// isEarly tells the early line from a close line that also has status -1 (an
// aborted request), which is a real request line. Only a request a route took
// reaches `http-request do-log`, so an early line always has an id. A request
// no route took has no id and never has an early line; its close line, when
// aborted, has status -1, an unset z and id "-": it is a request line, counted
// once as unrouted.
func isEarly(line []byte) bool {
	return bytes.Contains(line, earlyStatus) && bytes.Contains(line, earlyNoZ) &&
		!bytes.Contains(line, noID) && !bytes.Contains(line, noIDEmpty)
}

func (f startFilter) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := f.PacketConn.ReadFrom(b)
		if err != nil || !isEarly(b[:n]) {
			return n, a, err
		}
		f.wake()
	}
}

func newProxy(dir, bin string) (*proxy, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	// Nothing of an earlier run survives: no key, no socket.
	if err := cleanDir(dir); err != nil {
		return nil, err
	}
	l := layout{Dir: dir, Root: filepath.Join(dir, "cfg")}
	p := &proxy{l: l, stg: layout{Dir: dir, Root: filepath.Join(dir, "stage")}, log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		stop: make(chan struct{}), rc: rtClient{sock: l.sock(), calls: new(atomic.Uint64)}}
	p.own = &ownCounters{rc: p.rc}
	p.h = newHaproxy(bin, l)
	// No SO_RCVBUF here: it has no effect on a Unix datagram socket (measured);
	// the queue is the sender's SO_SNDBUF and net.unix.max_dgram_qlen.
	pc, err := net.ListenPacket("unixgram", l.logSock())
	if err != nil {
		return nil, err
	}
	p.rep = adapter.NewReporter(p.log, p.gauges, func() *sdk.Client {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.cli
	})
	p.rep.Meter().SetOwn(p.own.read)
	p.rep.SetReasonFunc(reasonOf)
	p.h.busy = p.rep.Wake
	adapter.StartReaper(&p.h.startMu, func() int { return int(p.h.pidCur.Load()) })
	p.startHub()
	go p.rep.Read(startFilter{PacketConn: pc, wake: p.rep.Wake})
	go p.rep.Pump(p.stop)
	go p.watch()
	return p, nil
}

// listenSpecs reads where the handed-over sockets are bound.
func listenSpecs(ctx context.Context) ([]listenSpec, []*os.File, error) {
	ls, err := sdk.Listeners(ctx)
	if err != nil {
		return nil, nil, err
	}
	var specs []listenSpec
	// descriptors 3 and 4 of every child are http and https, 5 is the edge
	// listener when the core hands one over (round 14a)
	files := make([]*os.File, 3)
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
			files[2] = l.File
			specs = append(specs, listenSpec{Addr: ap, Edge: true})
		}
	}
	if files[0] == nil || files[1] == nil {
		return nil, nil, errors.New("the core did not hand over both http and https")
	}
	if files[2] == nil {
		files = files[:2]
	}
	return specs, files, nil
}

// fetchCerts makes sure every certificate of the table is a PEM file, written
// from a clean re-encoding of what the core sent (S1).
func (p *proxy) fetchCerts(ctx context.Context, ids []string) error {
	for _, id := range ids {
		if _, err := os.Stat(p.l.pem(id)); err == nil {
			continue
		}
		c, err := p.client().ProxyCertificate(ctx, id)
		if err != nil {
			return fmt.Errorf("certificate %s: %w", id, err)
		}
		data, err := cleanPEM(c.ChainPEM, c.PrivateKeyPEM)
		if err != nil {
			return sdk.Errorf(sdk.CodeInvalid, "certificate %s: %v", id, err)
		}
		if err := writeFile(p.l.pem(id), data); err != nil {
			return err
		}
	}
	return nil
}

func (p *proxy) client() *sdk.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cli
}

// cleanStalePEMs removes the PEM files no table in force needs: the files on
// disk are the last table written (p.written), the process serves p.have. Called
// with op held; on a refused apply it removes what fetchCerts wrote for it.
func (p *proxy) cleanStalePEMs() {
	keep := map[string]bool{}
	for _, m := range []*model{p.have.m, p.written.m} {
		if m == nil {
			continue
		}
		for _, id := range m.certIDs() {
			keep[id] = true
		}
	}
	cleanPEMs(p.l, keep)
}

func (p *proxy) Apply(ctx context.Context, t sdk.ProxyTable) (sdk.ProxyApplied, error) {
	// A route whose rule field is refused is installed closed and named in the
	// answer; any other bad value refuses the whole table.
	split, err := adapter.SplitRulesWith(t, features)
	if err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
	}
	m, err := parse(split.Table)
	if err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeInvalid, "%v", err)
	}
	p.op.Lock()
	defer p.op.Unlock()
	applied, err := p.apply(ctx, t, m)
	if err != nil {
		p.cleanStalePEMs()
		return applied, err
	}
	// parse's own refusals are routes that SplitRules accepted and parse closed:
	// they were counted in neither list.
	applied.Refused = append(split.Refused, m.Refused...)
	applied.RuleRoutes = loadedRuleRoutes(split, m)
	return applied, nil
}

// loadedRuleRoutes is the answer's rule_routes: the routes with rule fields
// that neither the shared check nor parse closed (everything parse closes had
// rule fields, so the two counts do not overlap).
func loadedRuleRoutes(split adapter.RuleSplit, m *model) int {
	return split.RuleRoutes - m.ClosedRules
}

func (p *proxy) apply(ctx context.Context, t sdk.ProxyTable, m *model) (sdk.ProxyApplied, error) {
	if p.dead {
		return sdk.ProxyApplied{}, errors.New("the proxy is stopping")
	}
	p.mu.Lock()
	p.cli = sdk.ClientFrom(ctx)
	p.mu.Unlock()
	if p.h.files == nil {
		ls, files, err := listenSpecs(ctx)
		if err != nil {
			return sdk.ProxyApplied{}, err
		}
		p.ls, p.h.files = ls, files
	}
	if err := p.fetchCerts(ctx, m.certIDs()); err != nil {
		return sdk.ProxyApplied{}, err
	}
	began := time.Now()
	wf := m.text(p.l, p.ls, true)
	if strings.Contains(wf.CrtList, p.l.placeholder()) {
		if err := writePlaceholder(p.l.placeholder()); err != nil {
			return sdk.ProxyApplied{}, err
		}
	}
	// H4: the files in force are replaced only after HAProxy has checked a copy.
	if err := p.checkStaged(m); err != nil {
		return sdk.ProxyApplied{}, sdk.Errorf(sdk.CodeFailed, "%v", err)
	}
	// From here the proxy takes the new table: the Meter counts by its keys,
	// and by the old table's again when the apply fails.
	oldTable, applied := p.table, false
	p.rep.Meter().SetTable(t)
	defer func() {
		if !applied {
			p.rep.Meter().SetTable(oldTable)
		}
	}()
	if err := writeFiles(p.l, wf); err != nil {
		return sdk.ProxyApplied{}, err
	}
	want := snapshot{m: m, maps: wf.Maps, head: wf.Head}
	p.written = want
	how := "runtime"
	switch {
	case p.h.current() == nil:
		how = "start"
		if err := p.startFromFiles(); err != nil {
			if p.started {
				return sdk.ProxyApplied{}, p.fatal(err)
			}
			return sdk.ProxyApplied{}, err
		}
	case want.head != p.have.head:
		how = "reload"
		if err := p.reload(); err != nil {
			return sdk.ProxyApplied{}, p.fatal(err)
		}
	default:
		if err := p.pushRuntime(p.have, want); err != nil {
			if !errors.Is(err, errNeedReload) {
				p.log.Warn("a runtime command failed; one reload from the files", "error", err.Error())
			}
			how = "reload"
			if err := p.reload(); err != nil {
				return sdk.ProxyApplied{}, p.fatal(err)
			}
		} else {
			p.have = want
		}
	}
	keep := map[string]bool{}
	for _, id := range m.certIDs() {
		keep[id] = true
	}
	cleanPEMs(p.l, keep)
	p.table, applied = t, true
	// lines_read and proxy_requests: HAProxy's own count of requests against the
	// log lines the Meter has counted. A gap that grows at an apply means log
	// lines were lost between HAProxy and the adapter.
	own := p.own.read()
	p.log.Info("table applied", "generation", t.Generation, "routes", len(t.Routes), "how", how, "ms", time.Since(began).Milliseconds(),
		"proxy_requests", own.ProxyRequests, "lines_read", p.rep.Meter().LinesRead(), "lines_lost", own.LinesLost, "leaving", len(p.leave))
	p.mu.Lock()
	p.gen, p.routes, p.backend, p.lastErr = t.Generation, len(m.Routes), countBackends(m), ""
	p.wakeIDs = wakeIDsOf(m)
	p.mu.Unlock()
	// Round 11a: only now, with every server of the table added (the runtime
	// commands, or the new process), the hub may release a held request: it finds
	// the server in `use_backend`.
	if p.hub != nil {
		p.hub.Applied(hubRoutes(m))
	}
	return sdk.ProxyApplied{Generation: t.Generation}, nil
}

// checkStaged writes the new files in the stage directory and has HAProxy
// check them; the directory is removed after.
func (p *proxy) checkStaged(m *model) error {
	sf := m.text(p.stg, p.ls, true)
	defer os.RemoveAll(p.stg.Root)
	if err := writeFiles(p.stg, sf); err != nil {
		return err
	}
	if err := p.h.check(p.stg.cfg()); err != nil {
		return errors.New("the new configuration was refused by HAProxy")
	}
	return nil
}

// startFromFiles starts HAProxy on the files in force; what it serves is the
// table last written. Called with op held.
func (p *proxy) startFromFiles() error {
	c, err := p.h.begin(p.l.cfg(), nil)
	if err == nil {
		err = p.waitReady(c)
	}
	if err != nil {
		return err
	}
	p.started = true
	p.have = p.written
	p.clearLeaving()
	return nil
}

// reload starts a second process on the same sockets with -sf: the old one
// finishes its connections and leaves.
func (p *proxy) reload() error {
	old := p.h.current()
	p.own.fold() // the old process's counts reach the base before the new one starts at zero
	p.noteReload()
	c, err := p.h.begin(p.l.cfg(), old)
	if err == nil {
		err = p.waitReady(c)
	}
	if err != nil {
		return err
	}
	p.have = p.written
	p.clearLeaving() // the new process is made from the files: no leaving server
	return nil
}

// waitReady waits until the runtime socket answers from the child just started.
func (p *proxy) waitReady(c *child) error {
	for i := 0; i < 500; i++ {
		if !c.alive() {
			return errors.New("haproxy exited at start")
		}
		if in, err := p.own.probe(); err == nil && in.Pid == c.pid {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("haproxy's runtime socket does not answer")
}

// fatal ends the adapter after the answer: a table that may be half applied is
// never served (S2).
func (p *proxy) fatal(err error) error {
	p.dead = true
	p.log.Error("haproxy could not be brought to the table; the adapter exits", "error", err.Error())
	time.AfterFunc(500*time.Millisecond, func() {
		p.h.quit()
		os.Exit(1)
	})
	return fmt.Errorf("haproxy could not load the table: %w", err)
}

// watch starts HAProxy again from the files after it exits on its own.
func (p *proxy) watch() {
	pause := time.Second
	for {
		select {
		case <-p.stop:
			return
		case <-p.h.crashed:
		}
		p.mu.Lock()
		p.lastErr = "haproxy exited"
		p.mu.Unlock()
		p.log.Error("haproxy exited; starting it again from the files")
		for {
			select {
			case <-p.stop:
				return
			case <-time.After(pause):
			}
			p.op.Lock()
			err := error(nil)
			if !p.dead && p.h.current() == nil {
				err = p.startFromFiles()
			}
			p.op.Unlock()
			if err == nil {
				p.mu.Lock()
				p.lastErr = ""
				p.mu.Unlock()
				pause = time.Second
				break
			}
			p.log.Error("haproxy did not start again", "error", err.Error())
			pause = min(pause*2, 10*time.Second)
		}
	}
}

func (p *proxy) shutdown() {
	close(p.stop)
	p.h.quit()
}

func (p *proxy) Status(ctx context.Context) (sdk.ProxyStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rep.Wake() // the gauges are looked at when the core asks
	w, o := p.h.counts()
	p.h.mu.Lock()
	since := p.h.since
	p.h.mu.Unlock()
	st := sdk.ProxyStatus{Running: w == 1, Software: "haproxy", SoftwareVersion: p.h.version, Generation: p.gen,
		Since: since, Routes: p.routes, Backends: p.backend, Workers: w, OldWorkers: o, LastError: p.lastErr}
	p.limitStatus(&st)
	return st, nil
}
