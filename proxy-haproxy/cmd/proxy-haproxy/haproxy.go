package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
)

// child is one HAProxy process the adapter started.
type child struct {
	pid  int
	done chan struct{} // closed when the process has exited
}

func (c *child) alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

type startReq struct {
	args  []string
	once  bool // run to the end (`-c`) and report the result
	reply chan startRes
}

type startRes struct {
	c   *child
	err error
}

// haproxy starts, checks and signals the processes. There is no master
// process: the adapter is process 1 and starts every child itself, always from
// one goroutine that keeps its thread (the parent-death signal belongs to the
// thread that forks). Only the handed-over sockets are passed to a child.
type haproxy struct {
	bin   string
	l     layout
	files []*os.File // the handed-over sockets: descriptors 3 and 4 of every child
	reqs  chan startReq
	busy  func()

	startMu sync.Mutex // held from Start to the store of the pid (the reaper takes it)
	pidCur  atomic.Int64

	mu       sync.Mutex
	cur      *child
	draining []*child
	since    time.Time
	version  string
	crashed  chan struct{} // the current child exited without being replaced
}

func newHaproxy(bin string, l layout) *haproxy {
	h := &haproxy{bin: bin, l: l, reqs: make(chan startReq), crashed: make(chan struct{}, 1)}
	h.readVersion()
	go h.starter()
	return h
}

var versionRe = regexp.MustCompile(`version ([0-9]+\.[0-9]+\.[0-9]+)`)

func (h *haproxy) readVersion() {
	out, _ := exec.Command(h.bin, "-v").CombinedOutput()
	if m := versionRe.FindSubmatch(out); m != nil {
		h.version = string(m[1])
	}
}

// starter is the one goroutine that forks.
func (h *haproxy) starter() {
	runtime.LockOSThread()
	for r := range h.reqs {
		var res startRes
		if r.once {
			res.err = h.runOnce(r.args)
		} else {
			res.c, res.err = h.fork(r.args)
		}
		r.reply <- res
	}
}

func (h *haproxy) command(args []string) (*exec.Cmd, *os.File, *os.File, error) {
	cmd := exec.Command(h.bin, args...)
	cmd.Env = []string{} // HAProxy needs none, and nothing of ours leaks
	cmd.Dir = h.l.Dir
	cmd.ExtraFiles = h.files
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	adapter.SetPdeathsig(cmd, syscall.SIGTERM)
	return cmd, pr, pw, nil
}

func (h *haproxy) fork(args []string) (*child, error) {
	cmd, pr, pw, err := h.command(args)
	if err != nil {
		return nil, err
	}
	h.startMu.Lock()
	err = cmd.Start()
	c := &child{done: make(chan struct{})}
	if err == nil {
		c.pid = cmd.Process.Pid
		if e := noBlockOnLog(pw); e != nil {
			fmt.Fprintf(os.Stderr, "proxy-haproxy: log pipe stays blocking: %v\n", e)
		}
	}
	h.startMu.Unlock()
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		return nil, err
	}
	go func() { adapter.FilterKeys(pr, os.Stderr, h.busy, nil); _ = pr.Close() }()
	go func() {
		_ = cmd.Wait()
		close(c.done)
		h.mu.Lock()
		if h.cur == c {
			h.cur = nil
			h.pidCur.Store(0)
			select {
			case h.crashed <- struct{}{}:
			default:
			}
		}
		h.mu.Unlock()
	}()
	return c, nil
}

// runOnce runs HAProxy to its end. The reaper's lock is held for the whole
// run, so that nobody else waits for this child and takes its status.
func (h *haproxy) runOnce(args []string) error {
	cmd, pr, pw, err := h.command(args)
	if err != nil {
		return err
	}
	h.startMu.Lock()
	defer h.startMu.Unlock()
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return err
	}
	_ = pw.Close()
	logged := make(chan struct{})
	go func() { adapter.FilterKeys(pr, os.Stderr, nil, nil); _ = pr.Close(); close(logged) }()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	var werr error
	select {
	case werr = <-waited:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		<-waited
		werr = errors.New("timeout")
	}
	<-logged
	return werr
}

// check runs `haproxy -c` on a configuration file. Its output goes through the
// key filter to the log; the error carries none of it (rule S6).
func (h *haproxy) check(cfg string) error {
	r := startReq{args: []string{"-c", "-f", cfg}, once: true, reply: make(chan startRes, 1)}
	h.reqs <- r
	if res := <-r.reply; res.err != nil {
		return errors.New("the configuration check failed (see the plugin log)")
	}
	return nil
}

// spawn starts a child with the arguments and returns when it exists.
func (h *haproxy) spawn(args ...string) (*child, error) {
	r := startReq{args: args, reply: make(chan startRes, 1)}
	h.reqs <- r
	res := <-r.reply
	return res.c, res.err
}

// begin starts HAProxy on the configuration file. With old not nil, the new
// process takes over from it (-sf): the old one finishes its connections and
// leaves. old must be a child that has not been reaped.
func (h *haproxy) begin(cfg string, old *child) (*child, error) {
	args := []string{"-db", "-f", cfg}
	if old != nil && old.alive() {
		args = append(args, "-sf", strconv.Itoa(old.pid))
	}
	c, err := h.spawn(args...)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if old != nil && old.alive() {
		h.draining = append(h.draining, old)
	}
	h.cur = c
	h.pidCur.Store(int64(c.pid))
	h.since = time.Now()
	h.mu.Unlock()
	return c, nil
}

func (h *haproxy) current() *child {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur
}

// counts gives the running process (0 or 1) and the old ones still draining.
func (h *haproxy) counts() (workers, old int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur != nil && h.cur.alive() {
		workers = 1
	}
	live := h.draining[:0]
	for _, d := range h.draining {
		if d.alive() {
			live = append(live, d)
		}
	}
	h.draining = live
	return workers, len(live)
}

// quit asks every process for a graceful end and waits a little.
func (h *haproxy) quit() {
	h.mu.Lock()
	all := append([]*child{}, h.draining...)
	if h.cur != nil {
		all = append(all, h.cur)
	}
	h.mu.Unlock()
	for _, c := range all {
		if c.alive() {
			_ = syscall.Kill(c.pid, syscall.SIGUSR1)
		}
	}
	deadline := time.After(3 * time.Second) // the container stops within 10 s of SIGTERM
	for _, c := range all {
		select {
		case <-c.done:
		case <-deadline:
			if c.alive() {
				_ = syscall.Kill(c.pid, syscall.SIGKILL)
			}
		}
	}
}
