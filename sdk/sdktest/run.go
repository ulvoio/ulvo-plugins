package sdktest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// syncBuffer is a log sink that is safe to write and read concurrently.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Running is a plugin started in this process by Core.Start.
type Running struct {
	core   *Core
	cancel context.CancelFunc
	done   chan struct{}
	log    *syncBuffer
	err    error // set before done is closed
}

// UseRunner replaces sdk.RunWith for plugins started afterwards. It is for
// plugins that wrap or replace the SDK runtime, and for testing the suite.
func (c *Core) UseRunner(run func(context.Context, sdk.Plugin, sdk.Options) error) { c.runner = run }

// Start runs the plugin in this process with sdk.Run semantics, against this
// core's directory. The plugin is stopped when the test ends.
func (c *Core) Start(p sdk.Plugin) *Running { return c.StartWith(p, sdk.Options{}) }

// StartWith is Start with SDK options (Dir and Log are set by the harness
// unless the caller sets them).
func (c *Core) StartWith(p sdk.Plugin, o sdk.Options) *Running {
	c.t.Helper()
	r := &Running{core: c, done: make(chan struct{}), log: &syncBuffer{}}
	if o.Dir == "" {
		o.Dir = c.dir
	}
	if o.Log == nil {
		o.Log = r.log
	}
	// The fake core and the plugin are processes of one pid namespace.
	o.SamePIDNamespace = true
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	run := c.runner
	if run == nil {
		run = sdk.RunWith
	}
	go func() {
		r.err = run(ctx, p, o)
		close(r.done)
	}()
	c.t.Cleanup(func() { _ = r.Stop() })
	return r
}

// StartReady is Start followed by WaitReady; it fails the test when the plugin
// does not become ready.
func (c *Core) StartReady(p sdk.Plugin) *Running {
	c.t.Helper()
	r := c.Start(p)
	if err := r.WaitReady(10 * time.Second); err != nil {
		c.t.Fatalf("plugin not ready: %v\nplugin log:\n%s", err, r.Log())
	}
	return r
}

// WaitReady waits until the core has answered a hello and the plugin has
// started serving, or the plugin has exited (then it returns its error).
func (r *Running) WaitReady(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	helloDone := make(chan error, 1)
	go func() { helloDone <- r.core.WaitHello(ctx) }()
	select {
	case err := <-helloDone:
		if err != nil {
			return err
		}
	case <-r.done:
		return fmt.Errorf("plugin exited before hello succeeded: %v", r.err)
	}
	// Hooks wait for the first configuration; a health call tells when the
	// plugin serves. Failing here means the plugin refused its configuration.
	for ctx.Err() == nil {
		select {
		case <-r.done:
			return fmt.Errorf("plugin exited after hello: %v", r.err)
		default:
		}
		if err := r.core.Health(ctx); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("plugin did not answer health: %w", ctx.Err())
}

// Exited waits up to timeout for the plugin to stop on its own and returns the
// error of sdk.Run. ok is false when it is still running.
func (r *Running) Exited(timeout time.Duration) (err error, ok bool) {
	select {
	case <-r.done:
		return r.err, true
	case <-time.After(timeout):
		return nil, false
	}
}

// Stop cancels the plugin (like SIGTERM) and waits up to 15 seconds for Run
// to return. It returns the error of Run.
func (r *Running) Stop() error {
	r.cancel()
	select {
	case <-r.done:
		return r.err
	case <-time.After(15 * time.Second):
		return fmt.Errorf("plugin did not stop within 15 seconds")
	}
}

// Log returns what the plugin logged so far.
func (r *Running) Log() string { return r.log.String() }
