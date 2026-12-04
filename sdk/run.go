package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/podos-org/podos-plugins/internal/h1"
)

// Options tune Run. The zero value is what a plugin in a container wants.
type Options struct {
	// Dir is the socket directory. Default: $PODOS_PLUGIN_DIR.
	Dir string
	// Log receives the plugin log. Default: standard error.
	Log io.Writer
	// ShutdownTimeout bounds the wait for running hooks after SIGTERM or
	// cancellation. Default 5 seconds; the protocol allows 10 in total.
	ShutdownTimeout time.Duration
	// HelloTimeout bounds the handshake. Default 30 seconds (section 4).
	HelloTimeout time.Duration
	// BodyReadTimeout bounds the time to read one hook's request body.
	// Default 30 seconds.
	BodyReadTimeout time.Duration
	// SamePIDNamespace serves a caller of the plugin's own pid namespace. By
	// default such a caller is refused (Linux; PROTOCOL.md 13.16's Q5): only the
	// core, outside the container, calls the hooks. Tests that run the plugin
	// and a fake core as processes of one namespace set it, or
	// EnvSamePIDNamespace for a plugin binary they start.
	SamePIDNamespace bool
}

// Run serves the plugin until ctx is done or SIGTERM/SIGINT arrives, then
// shuts down within ShutdownTimeout and returns nil. It returns an error
// when the plugin is invalid, the sockets cannot be set up, the handshake
// fails (including unsupported_version: the caller must then exit non-zero),
// or the first configuration is rejected.
func Run(ctx context.Context, p Plugin) error { return RunWith(ctx, p, Options{}) }

// RunWith is Run with options.
func RunWith(ctx context.Context, p Plugin, o Options) error {
	p = p.effective()
	if err := p.validate(); err != nil {
		return err
	}
	if o.Dir == "" {
		o.Dir = os.Getenv(EnvPluginDir)
	}
	if o.Dir == "" {
		return fmt.Errorf("sdk: %s is not set", EnvPluginDir)
	}
	if o.Log == nil {
		o.Log = os.Stderr
	}
	if o.ShutdownTimeout <= 0 {
		o.ShutdownTimeout = 5 * time.Second
	}
	if o.HelloTimeout <= 0 {
		o.HelloTimeout = 30 * time.Second
	}
	if o.BodyReadTimeout <= 0 {
		o.BodyReadTimeout = 30 * time.Second
	}
	// Everything that reaches the plugin log through Logger loses the values
	// of the secret fields. Output written elsewhere (fmt.Println, the log
	// package) is not filtered.
	red := &redactor{}
	log := slog.New(slog.NewTextHandler(redactWriter{w: o.Log, r: red}, nil))

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()

	sockPath := filepath.Join(o.Dir, PluginSocket)
	ln, err := listenPrivate(o.Dir, sockPath)
	if err != nil {
		return err
	}
	client := coreClient(o.Dir)
	defer client.Close()

	s := newServer(p, client, log, red, o.BodyReadTimeout)
	handlers, cancelHandlers := context.WithCancel(context.Background())
	srv := &h1.Server{
		Handler:       s.handle,
		BaseContext:   handlers,
		HeaderTimeout: 10 * time.Second,
		BodyTimeout:   o.BodyReadTimeout,
		MaxBody:       MaxTableBytes,
	}
	serveErr := make(chan error, 1)
	if !o.SamePIDNamespace && os.Getenv(EnvSamePIDNamespace) != "1" {
		ln = newPeerGuard(ln, log)
	}
	go func() { serveErr <- srv.Serve(ln) }()

	err = s.start(ctx, o.HelloTimeout)
	if err == nil {
		log.Info("ready", "plugin", p.Name, "version", p.Version)
		select {
		case <-ctx.Done():
		case err = <-serveErr:
			if errors.Is(err, h1.ErrServerClosed) {
				err = nil
			}
		}
	}

	// Cancel the contexts of running hooks first so that they can finish.
	cancelHandlers()
	sctx, cancel := context.WithTimeout(context.Background(), o.ShutdownTimeout)
	defer cancel()
	if serr := srv.Shutdown(sctx); serr != nil {
		srv.Close()
	}
	_ = os.Remove(sockPath)
	log.Info("stopped")
	return err
}

// Main runs the plugin and exits the process: status 0 after a clean
// shutdown, 1 on any error (the reason goes to standard error).
func Main(p Plugin) {
	if err := Run(context.Background(), p); err != nil {
		fmt.Fprintln(os.Stderr, "plugin:", err)
		os.Exit(1)
	}
}

// start performs the handshake and applies the first configuration.
func (s *server) start(ctx context.Context, helloTimeout time.Duration) error {
	hctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	resp, err := s.client.hello(hctx, HelloRequest{
		Name:            s.p.Name,
		Version:         s.p.Version,
		Protocols:       s.p.Protocols,
		ExtensionPoints: s.p.ExtensionPoints,
		Features:        s.p.Features,
	})
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == CodeUnsupportedVersion {
			return fmt.Errorf("sdk: no common protocol version (plugin speaks %v, core supports %v): %w",
				s.p.Protocols, e.Supported, err)
		}
		return fmt.Errorf("sdk: hello: %w", err)
	}
	if !slices.Contains(s.p.Protocols, resp.Protocol) {
		return fmt.Errorf("sdk: core chose protocol %q, which the plugin does not speak", resp.Protocol)
	}
	s.hello.Store(&resp)
	cctx, ccancel := context.WithTimeout(s.handlerContext(ctx, ""), configChangedDeadline)
	defer ccancel()
	if err := s.applyConfig(cctx, resp.Config, resp.ConfigVersion); err != nil {
		e := s.toError(err)
		sctx, scancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer scancel()
		_ = s.client.SetStatus(sctx, StateFailing, "configuration rejected: "+e.Message)
		return fmt.Errorf("sdk: first configuration rejected: %s", e.Message)
	}
	close(s.ready)
	return nil
}

// listenPrivate binds plugin.sock so that it is never reachable with a mode
// wider than 0600. It binds inside a fresh 0700 directory, sets the mode, and
// renames the socket into place (which also replaces a stale one).
func listenPrivate(dir, final string) (net.Listener, error) {
	tmp, err := os.MkdirTemp(dir, ".s-")
	if err != nil {
		return nil, fmt.Errorf("sdk: create socket directory: %w", err)
	}
	defer os.Remove(tmp)
	bound := filepath.Join(tmp, "s")
	ln, err := net.Listen("unix", bound)
	if err != nil {
		return nil, fmt.Errorf("sdk: listen: %w", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	fail := func(err error) (net.Listener, error) {
		_ = ln.Close()
		_ = os.Remove(bound)
		return nil, err
	}
	if err := os.Chmod(bound, 0o600); err != nil {
		return fail(fmt.Errorf("sdk: chmod socket: %w", err))
	}
	if err := os.Rename(bound, final); err != nil {
		return fail(fmt.Errorf("sdk: move socket into place: %w", err))
	}
	return ln, nil
}
