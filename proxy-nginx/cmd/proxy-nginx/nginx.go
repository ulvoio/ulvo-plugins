package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/internal/h1"
)

// nginx is the child process and the way to reach its control socket.
type nginx struct {
	bin, dir string
	files    []*os.File // the handed-over sockets, kept for every restart
	hc       *h1.Client // the control socket; every call has its own connection
	busy     func()     // a request began (route.js said so on nginx's stderr); may be nil
	// ctlCalls counts the requests the adapter made to the control server since
	// this nginx started; stub_status counts them too and they are not traffic.
	ctlCalls atomic.Uint64
	// logLost counts the warnings nginx wrote for a log line it could not send
	// to the log socket; it is not reset at a restart (a total that only grows).
	logLost atomic.Uint64
	// marks counts the fixed markers of route.js on nginx's stderr (round 15f-2);
	// workerDied is called when nginx says a worker exited on a signal (may be nil).
	marks      markCounts
	workerDied func()

	version string
	pid     atomic.Int64 // 0 when not running
	startMu sync.Mutex   // held from cmd.Start to the store of pid
	since   time.Time
	lastErr string
	done    chan struct{} // closed when the current process has exited
}

func newNginx(bin, dir string) *nginx {
	sock := filepath.Join(dir, "ctl.sock")
	return &nginx{bin: bin, dir: dir, hc: &h1.Client{
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
}

// ctlTimeout bounds one call to the control socket.
const ctlTimeout = 10 * time.Second

var versionRe = regexp.MustCompile(`nginx/([0-9][0-9A-Za-z.]*)`)

func (n *nginx) readVersion() {
	out, _ := exec.Command(n.bin, "-v").CombinedOutput()
	if m := versionRe.FindSubmatch(out); m != nil {
		n.version = string(m[1])
	}
}

// mallocTunables turns off glibc's per-thread cache of small freed chunks. An
// open request costs the worker about 70 KiB (its pools and njs's copy of the
// script); after a burst of 512 a few cached chunks at the end of the heap kept
// all 34 MiB from going back to the system, for good. Without the cache 2 MiB
// stay. A worker has one thread, so the cache saves it no lock.
const mallocTunables = "GLIBC_TUNABLES=glibc.malloc.tcache_count=0"

// start runs nginx with the sockets as descriptors 3, 4, ... and returns
// when the process exists. It must be called from a goroutine that has
// locked its thread (the parent-death signal).
func (n *nginx) start() error {
	cmd := exec.Command(n.bin, "-p", n.dir+"/", "-c", filepath.Join(n.dir, "nginx.conf"), "-e", "stderr")
	fds := ""
	for i := range n.files {
		fds += strconv.Itoa(3+i) + ";"
	}
	cmd.Env = []string{"NGINX=" + fds, mallocTunables}
	cmd.ExtraFiles = n.files
	// A pipe of our own (not a copying goroutine of exec): a worker that outlives
	// the master must not hold Wait.
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	adapter.SetPdeathsig(cmd, syscall.SIGQUIT)
	_ = os.Remove(filepath.Join(n.dir, "ctl.sock"))
	n.ctlCalls.Store(0) // the new nginx counts its requests from 0
	// The reaper takes startMu: it must not reap a master that died before
	// its pid was stored.
	n.startMu.Lock()
	err = cmd.Start()
	if err == nil {
		n.pid.Store(int64(cmd.Process.Pid))
		if e := noBlockOnLog(pw); e != nil {
			fmt.Fprintf(os.Stderr, "proxy-nginx: log pipe stays blocking: %v\n", e)
		}
	}
	n.startMu.Unlock()
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		return err
	}
	out := &markWriter{w: os.Stderr, counts: &n.marks, workers: n.workerDied}
	go func() { copyLog(pr, out, n.busy, func() { n.logLost.Add(1) }); _ = pr.Close() }()
	n.since = time.Now()
	n.done = make(chan struct{})
	done := n.done
	go func() { _ = cmd.Wait(); n.pid.Store(0); close(done) }()
	return nil
}

// restrictControl takes the control socket to mode 0600. nginx creates a Unix
// socket for everyone (0666, fixed in its source; `listen` has no mode), and
// the socket can rewrite the whole table. Its one client is this adapter, the
// user that started nginx: a worker needs no access to the file (it accepts on
// the descriptor it inherited), so the owner alone may connect. The directory
// (0700, or 0711 when started as root) stays the first guard for the moment
// between the bind and this call.
func (n *nginx) restrictControl() bool {
	return os.Chmod(filepath.Join(n.dir, "ctl.sock"), 0o600) == nil
}

// waitReady waits until the control socket answers.
func (n *nginx) waitReady(d <-chan struct{}) error {
	for i := 0; i < 500; i++ {
		select {
		case <-d:
			return errors.New("nginx exited at start")
		default:
		}
		// the first call to the socket comes after its mode is set
		if !n.restrictControl() {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if _, err := n.get("/inflight"); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("nginx control socket does not answer")
}

// gauges reads the in-flight count of every route from njs; nil when nginx
// does not answer.
func (n *nginx) gauges() map[string]int {
	b, err := n.get("/inflight")
	if err != nil {
		return nil
	}
	var cur map[string]float64
	if json.Unmarshal(b, &cur) != nil {
		return nil
	}
	m := make(map[string]int, len(cur))
	for id, f := range cur {
		m[id] = int(f)
	}
	return m
}

func (n *nginx) get(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ctlTimeout)
	defer cancel()
	resp, err := n.hc.Do(ctx, h1.MethodGet, path, nil, nil, 4<<20)
	if err != nil {
		return nil, err
	}
	n.ctlCalls.Add(1) // answered: nginx counted it (a failed dial is not counted)
	if resp.Status != 200 {
		return nil, fmt.Errorf("control: HTTP %d", resp.Status)
	}
	return resp.Body, nil
}

type setBody struct {
	Z   string            `json:"z"`
	Set map[string]string `json:"set,omitempty"`
	Del []string          `json:"del,omitempty"`
}

func (n *nginx) post(b setBody) error {
	buf, _ := json.Marshal(b)
	ctx, cancel := context.WithTimeout(context.Background(), ctlTimeout)
	defer cancel()
	resp, err := n.hc.Do(ctx, h1.MethodPost, "/set", [][2]string{{"Content-Type", "application/json"}}, buf, 512)
	if err == nil || errors.Is(err, h1.ErrTooLarge) {
		n.ctlCalls.Add(1) // answered: nginx counted it
	}
	if errors.Is(err, h1.ErrTooLarge) {
		// An error text over the limit: the call failed all the same.
		return errors.New("control: error answer too large")
	}
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return fmt.Errorf("control HTTP %d: %s", resp.Status, strings.TrimSpace(string(resp.Body)))
	}
	return nil
}

// postRaw posts a JSON body to a path of the control socket (reap).
func (n *nginx) postRaw(path string, body []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), ctlTimeout)
	defer cancel()
	resp, err := n.hc.Do(ctx, h1.MethodPost, path, [][2]string{{"Content-Type", "application/json"}}, body, 512)
	if err == nil || errors.Is(err, h1.ErrTooLarge) {
		n.ctlCalls.Add(1)
	}
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return fmt.Errorf("control HTTP %d", resp.Status)
	}
	return nil
}

func (n *nginx) signal(s syscall.Signal) {
	if pid := int(n.pid.Load()); pid > 0 {
		_ = syscall.Kill(pid, s)
	}
}

// workers counts the children of the master and those that are shutting down.
func (n *nginx) workers() (workers, old int) {
	pid := int(n.pid.Load())
	if pid == 0 {
		return 0, 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil {
		return 0, 0
	}
	for _, f := range strings.Fields(string(b)) {
		cl, _ := os.ReadFile("/proc/" + f + "/cmdline")
		if bytes.Contains(cl, []byte("shutting down")) {
			old++
		} else {
			workers++
		}
	}
	return workers, old
}

// supervise keeps nginx running until stop is closed: on an exit it starts it
// again after a pause and calls ready, which loads the table.
func (n *nginx) supervise(stop <-chan struct{}, started func(), ready func(), fail func(error)) {
	runtime.LockOSThread()
	pause := time.Second
	first := true
	for {
		if err := n.start(); err != nil {
			fail(err)
		} else {
			if first {
				started()
				first = false
			}
			if err := n.waitReady(n.done); err != nil {
				fail(err)
			} else {
				ready()
				pause = time.Second
			}
			select {
			case <-n.done:
			case <-stop:
				return
			}
			fail(errors.New("nginx exited"))
			// A master that was killed leaves its workers: they hold the
			// public sockets and serve the old tables beside the new master.
			// In its container the adapter is process 1 and nothing but nginx
			// runs beside it; kill(-1) never signals the caller. Outside a
			// container (a test) it would reach every process: never there.
			if os.Getpid() == 1 {
				_ = syscall.Kill(-1, syscall.SIGKILL)
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, 10*time.Second)
	}
}

// quit asks for a graceful end and waits for it.
func (n *nginx) quit() {
	d := n.done
	if d == nil || n.pid.Load() == 0 {
		return
	}
	n.signal(syscall.SIGQUIT)
	select {
	case <-d:
	case <-time.After(3 * time.Second): // the container stops within 10 s of SIGTERM
		n.signal(syscall.SIGKILL)
		<-d
	}
}
