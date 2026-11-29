package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// nginx is the child process and the way to reach its control socket.
type nginx struct {
	bin, dir string
	files    []*os.File // the handed-over sockets, kept for every restart
	hc       *http.Client
	busy     func() // a request began (route.js said so on nginx's stderr); may be nil

	version string
	pid     atomic.Int64 // 0 when not running
	since   time.Time
	lastErr string
	done    chan struct{} // closed when the current process has exited
}

func newNginx(bin, dir string) *nginx {
	sock := filepath.Join(dir, "ctl.sock")
	return &nginx{bin: bin, dir: dir, hc: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
			DisableKeepAlives: true,
		},
	}}
}

var versionRe = regexp.MustCompile(`nginx/([0-9][0-9A-Za-z.]*)`)

func (n *nginx) readVersion() {
	out, _ := exec.Command(n.bin, "-v").CombinedOutput()
	if m := versionRe.FindSubmatch(out); m != nil {
		n.version = string(m[1])
	}
}

// start runs nginx with the sockets as descriptors 3, 4, ... and returns
// when the process exists. It must be called from a goroutine that has
// locked its thread (the parent-death signal).
func (n *nginx) start() error {
	cmd := exec.Command(n.bin, "-p", n.dir+"/", "-c", filepath.Join(n.dir, "nginx.conf"), "-e", "stderr")
	fds := ""
	for i := range n.files {
		fds += strconv.Itoa(3+i) + ";"
	}
	cmd.Env = []string{"NGINX=" + fds}
	cmd.ExtraFiles = n.files
	// A pipe of our own (not a copying goroutine of exec): a worker that outlives
	// the master must not hold Wait.
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	setPdeathsig(cmd)
	_ = os.Remove(filepath.Join(n.dir, "ctl.sock"))
	err = cmd.Start()
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		return err
	}
	go func() { filterKeys(pr, os.Stderr, n.busy); _ = pr.Close() }()
	n.pid.Store(int64(cmd.Process.Pid))
	n.since = time.Now()
	n.done = make(chan struct{})
	done := n.done
	go func() { _ = cmd.Wait(); n.pid.Store(0); close(done) }()
	return nil
}

// waitReady waits until the control socket answers.
func (n *nginx) waitReady(d <-chan struct{}) error {
	for i := 0; i < 500; i++ {
		select {
		case <-d:
			return errors.New("nginx exited at start")
		default:
		}
		if _, err := n.get("/inflight"); err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("nginx control socket does not answer")
}

func (n *nginx) get(path string) ([]byte, error) {
	resp, err := n.hc.Get("http://ctl" + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("control: %s", resp.Status)
	}
	return b, nil
}

type setBody struct {
	Z   string            `json:"z"`
	Set map[string]string `json:"set,omitempty"`
	Del []string          `json:"del,omitempty"`
}

func (n *nginx) post(b setBody) error {
	buf, _ := json.Marshal(b)
	resp, err := n.hc.Post("http://ctl/set", "application/json", bytes.NewReader(buf))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != 200 {
		return fmt.Errorf("control %s: %s", resp.Status, strings.TrimSpace(string(msg)))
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
