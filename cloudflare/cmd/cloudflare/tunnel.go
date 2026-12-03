package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
)

const (
	tokenFileName   = "tunnel-token"
	stableAfter     = time.Minute // a run this long resets the back-off
	metricsLimit    = 1 << 20
	connectionsName = "cloudflared_tunnel_ha_connections"
)

// supervisor runs cloudflared as a child of the adapter and restarts it with
// back-off. The tunnel's token comes from the API at every start, goes to a
// 0600 file on the entry's tmpfs and is named only by TUNNEL_TOKEN_FILE.
type supervisor struct {
	opts   options
	fetch  func(context.Context) (string, error)
	secret string // the API token, removed from what cloudflared prints

	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	running bool
	last    string
}

func newSupervisor(o options, fetch func(context.Context) (string, error), apiToken string) *supervisor {
	return &supervisor{opts: o, fetch: fetch, secret: apiToken}
}

func (s *supervisor) start() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go s.loop(ctx)
}

// stop ends the child (SIGTERM, then a kill) and waits for the loop.
func (s *supervisor) stop() {
	s.cancel()
	<-s.done
}

func (s *supervisor) setState(running bool, last string) {
	s.mu.Lock()
	s.running = running
	if last != "" {
		s.last = clean(last, s.secret)
	}
	s.mu.Unlock()
}

func (s *supervisor) loop(ctx context.Context) {
	defer close(s.done)
	wait := s.opts.backoffMin
	for ctx.Err() == nil {
		began := time.Now()
		err := s.runOnce(ctx)
		s.setState(false, "")
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.setState(false, err.Error())
			slog.Warn("cloudflared stopped", "error", clean(err.Error(), s.secret))
		}
		if time.Since(began) >= stableAfter {
			wait = s.opts.backoffMin
		}
		if sleepCtx(ctx, wait) != nil {
			return
		}
		wait = min(wait*2, s.opts.backoffMax)
	}
}

func (s *supervisor) args() []string {
	return []string{"tunnel", "--no-autoupdate", "--edge-ip-version", "4", "--metrics", s.opts.metricsAddr, "run"}
}

func (s *supervisor) runOnce(ctx context.Context) error {
	tok, err := s.fetch(ctx)
	if err != nil {
		return fmt.Errorf("the tunnel's token cannot be fetched: %w", err)
	}
	path, err := writeTokenFile(s.opts.secretsDir, tok)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	cmd := exec.Command(s.opts.bin, s.args()...)
	// Only what cloudflared needs; nothing of the adapter's environment.
	cmd.Env = append([]string{"TUNNEL_TOKEN_FILE=" + path, "PATH=/usr/local/bin", "HOME=/tmp"}, s.opts.childEnv...)
	cmd.Dir = "/"
	// No descriptor but 0, 1 and 2: ExtraFiles is empty and the adapter's own
	// descriptors are close-on-exec (closeInherited at start).
	cmd.Stdin = nil
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			slog.Info("cloudflared", "line", clean(sc.Text(), s.secret, tok))
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	// The signal at the adapter's death belongs to the thread that starts
	// the child, so this goroutine keeps its thread until the child is up.
	runtime.LockOSThread()
	adapter.SetPdeathsig(cmd, syscall.SIGTERM)
	err = cmd.Start()
	runtime.UnlockOSThread()
	if err != nil {
		_ = pw.Close()
		<-logDone
		return fmt.Errorf("cloudflared did not start: %s", clean(err.Error(), tok))
	}
	s.setState(true, "")
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err = <-exited:
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err = <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			err = <-exited
		}
	}
	_ = pw.Close()
	<-logDone
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("cloudflared ended: %s", clean(err.Error(), tok))
	}
	return nil
}

// writeTokenFile writes the tunnel's token to dir with mode 0600, replacing
// an older file; it is the only place the token is stored.
func writeTokenFile(dir, tok string) (string, error) {
	path := filepath.Join(dir, tokenFileName)
	_ = os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("the token file cannot be made in %s: %w", dir, err)
	}
	_, err = f.WriteString(tok)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("the token file cannot be written: %w", err)
	}
	return path, nil
}

// state reports whether the child runs, how many connections it holds (from
// its metrics) and the last reason it stopped.
func (s *supervisor) state(ctx context.Context) (running bool, conns int, last string) {
	s.mu.Lock()
	running, last = s.running, s.last
	s.mu.Unlock()
	if !running {
		return false, 0, last
	}
	n, err := scrapeConnections(ctx, s.opts.metricsAddr)
	if err != nil {
		return true, 0, last
	}
	return true, n, last
}

// scrapeConnections reads cloudflared's metrics on a loopback address.
func scrapeConnections(ctx context.Context, addr string) (int, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return 0, fmt.Errorf("the metrics address is not on loopback")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/metrics", nil)
	if err != nil {
		return 0, err
	}
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(io.LimitReader(resp.Body, metricsLimit))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, connectionsName+" ") || strings.HasPrefix(line, connectionsName+"{") {
			f := strings.Fields(line)
			v, err := strconv.ParseFloat(f[len(f)-1], 64)
			return int(v), err
		}
	}
	return 0, fmt.Errorf("no connections metric")
}
