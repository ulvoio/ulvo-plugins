package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/podos-org/podos-plugins/internal/h1"
)

// Hook deadlines (protocol section 7). The core closes the connection when
// they pass; the SDK also puts them on the handler's context.
const (
	healthDeadline        = 5 * time.Second
	configChangedDeadline = 10 * time.Second
	tickDeadline          = 60 * time.Second
	actionDeadline        = 600 * time.Second
	dnsDeadline           = 60 * time.Second
	convergeDeadline      = 120 * time.Second
	signDeadline          = 60 * time.Second

	maxLineBytes = 64 << 10
	maxIDLen     = 128
	maxNameLen   = 255
	maxValueLen  = 4096
)

var operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// server serves the hooks on plugin.sock.
type server struct {
	p      Plugin
	client *Client
	log    *slog.Logger
	red    *redactor
	// bodyTimeout bounds the time to read a hook's request body.
	bodyTimeout time.Duration
	// ready is closed once hello and the first configuration succeeded;
	// hooks wait for it.
	ready chan struct{}
	hello atomic.Pointer[HelloResponse]
}

func newServer(p Plugin, client *Client, log *slog.Logger, red *redactor, bodyTimeout time.Duration) *server {
	client.red = red
	return &server{p: p, client: client, log: log, red: red, bodyTimeout: bodyTimeout, ready: make(chan struct{})}
}

// applyConfig hands a configuration to the plugin. A panic in the handler
// becomes a failed error; its value is not shown.
func (s *server) applyConfig(ctx context.Context, cfg Config, version int) error {
	s.red.learn(cfg)
	if s.p.ConfigChanged == nil {
		return nil
	}
	_, err := safely(func() (any, error) { return nil, s.p.ConfigChanged(ctx, cfg, version) })
	return err
}

// handlerContext adds the client, the logger, the hello answer and the
// request id to ctx.
func (s *server) handlerContext(ctx context.Context, id string) context.Context {
	l := s.log
	if id != "" {
		ctx = WithRequestID(ctx, id)
		l = l.With("request_id", id)
	}
	ctx = context.WithValue(ctx, keyClient, s.client)
	if h := s.hello.Load(); h != nil {
		ctx = context.WithValue(ctx, keyHello, *h)
	}
	return context.WithValue(ctx, keyLogger, l)
}

// requestID returns the Podos-Request-Id header when it is safe to log and to
// send back: at most 128 printable ASCII characters.
func requestID(r *h1.Request) string {
	id := r.Header.Get(HeaderRequestID)
	if len(id) > maxIDLen {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return ""
		}
	}
	return id
}

func (s *server) handle(w *h1.ResponseWriter, r *h1.Request) {
	name, ok := strings.CutPrefix(r.Path, HookPrefix+"/")
	if !ok {
		s.fail(w, Errorf(CodeNotFound, "unknown path"))
		return
	}
	switch name {
	case "health":
		s.serve(w, r, name, h1.MethodGet, healthDeadline, s.health)
	case "config-changed":
		s.serve(w, r, name, h1.MethodPost, configChangedDeadline, s.configChanged)
	case "tick":
		s.serve(w, r, name, h1.MethodPost, tickDeadline, s.tick)
	case "proxy/apply":
		s.serveIf(s.p.Proxy != nil, w, r, name, ApplyDeadline, s.proxyApply)
	case "proxy/status":
		s.serveIf2(s.p.Proxy != nil, w, r, name, h1.MethodGet, StatusDeadline, s.proxyStatus)
	case "edge/converge":
		s.serveIf(s.p.Edge != nil, w, r, name, convergeDeadline, s.edgeConverge)
	case "dns/present":
		s.serveIf(s.p.DNS != nil, w, r, name, dnsDeadline, s.dnsPresent)
	case "dns/cleanup":
		s.serveIf(s.p.DNS != nil, w, r, name, dnsDeadline, s.dnsCleanup)
	case "dns/converge":
		s.serveIf(s.p.DNS != nil, w, r, name, convergeDeadline, s.dnsConverge)
	case "certificates/sign":
		s.serveIf(s.p.Certificates != nil, w, r, name, signDeadline, s.sign)
	default:
		if action, ok := strings.CutPrefix(name, "action/"); ok {
			s.serveAction(w, r, action)
			return
		}
		s.fail(w, Errorf(CodeNotFound, "unknown hook"))
	}
}

// serveIf answers not_found for a hook of an extension point the plugin does
// not implement.
func (s *server) serveIf(implemented bool, w *h1.ResponseWriter, r *h1.Request, name string, d time.Duration, fn hookFunc) {
	if !implemented {
		s.fail(w, Errorf(CodeNotFound, "extension point of %s is not implemented by this plugin", name))
		return
	}
	s.serve(w, r, name, h1.MethodPost, d, fn)
}

// serveIf2 is serveIf for a hook with another method.
func (s *server) serveIf2(implemented bool, w *h1.ResponseWriter, r *h1.Request, name, method string, d time.Duration, fn hookFunc) {
	if !implemented {
		s.fail(w, Errorf(CodeNotFound, "extension point of %s is not implemented by this plugin", name))
		return
	}
	s.serve(w, r, name, method, d, fn)
}

// bodyLimit is the largest request body a hook takes: 1 MiB, and 8 MiB for
// the proxy table.
func bodyLimit(r *h1.Request) int {
	if r.Path == HookApply {
		return MaxTableBytes
	}
	return MaxBodyBytes
}

type hookFunc func(ctx context.Context, body []byte) (any, error)

// prepare does what every hook needs before its own code: check the method,
// build the context, read the body (at most 1 MiB), wait for readiness.
// On failure it has answered and returns ok=false.
func (s *server) prepare(w *h1.ResponseWriter, r *h1.Request, method string, d time.Duration) (ctx context.Context, cancel context.CancelFunc, body []byte, ok bool) {
	if r.Method != method {
		s.fail(w, Errorf(CodeNotFound, "unknown hook"))
		return nil, nil, nil, false
	}
	ctx, cancel = context.WithTimeout(r.Context(), d)
	ctx = s.handlerContext(ctx, requestID(r))
	// The server has read the body already, within its body timeout.
	limit := bodyLimit(r)
	body = r.Body
	var err error
	if errors.Is(r.BodyErr, h1.ErrTooLarge) || len(body) > limit {
		err = Errorf(CodeInvalid, "request body larger than %d MiB", limit>>20)
	} else if r.BodyErr != nil {
		err = Errorf(CodeInvalid, "cannot read request body")
	}
	if err == nil {
		select {
		case <-s.ready:
		case <-ctx.Done():
			err = Errorf(CodeUnavailable, "plugin is not ready")
		}
	}
	if err != nil {
		s.respondError(ctx, w, "", err)
		cancel()
		return nil, nil, nil, false
	}
	return ctx, cancel, body, true
}

func (s *server) serve(w *h1.ResponseWriter, r *h1.Request, name, method string, d time.Duration, fn hookFunc) {
	ctx, cancel, body, ok := s.prepare(w, r, method, d)
	if !ok {
		return
	}
	defer cancel()
	start := time.Now()
	res, err := safely(func() (any, error) { return fn(ctx, body) })
	if err != nil {
		s.respondError(ctx, w, name, err)
		return
	}
	if res == nil {
		res = struct{}{}
	}
	s.writeJSON(w, 200, res)
	Logger(ctx).Debug("hook done", "hook", name, "duration_ms", time.Since(start).Milliseconds())
}

// safely runs fn and turns a panic into a failed error. The panic value is
// not logged or sent: it may contain anything.
func safely(fn func() (any, error)) (res any, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			res, err = nil, Errorf(CodeFailed, "internal error in plugin handler (%T)", rec)
		}
	}()
	return fn()
}

// toError classifies a handler error.
func (s *server) toError(err error) *Error {
	var e *Error
	switch {
	case errors.As(err, &e):
		c := *e
		if !c.Code.known() {
			c.Code = CodeFailed
		}
		c.Message = truncate(oneLine(s.red.apply(c.Message)), maxMessage)
		return &c
	case errors.Is(err, context.DeadlineExceeded):
		return Errorf(CodeUnavailable, "deadline exceeded")
	case errors.Is(err, context.Canceled):
		return Errorf(CodeUnavailable, "cancelled")
	}
	return &Error{Code: CodeFailed, Message: truncate(oneLine(s.red.apply(err.Error())), maxMessage)}
}

func (s *server) respondError(ctx context.Context, w *h1.ResponseWriter, hook string, err error) {
	e := s.toError(err)
	Logger(ctx).Warn("hook failed", "hook", hook, "code", string(e.Code), "message", e.Message)
	s.fail(w, e)
}

func (s *server) fail(w *h1.ResponseWriter, e *Error) {
	s.writeJSON(w, e.Code.status(), e)
}

func (s *server) writeJSON(w *h1.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err == nil && len(b) > MaxBodyBytes {
		err = errors.New("answer larger than 1 MiB")
	}
	if err != nil {
		status = 500
		b = []byte(`{"code":"failed","message":"the answer could not be encoded or is too large"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Send(status, b)
}

// decode reads a JSON body into v. An empty body counts as {}. Unknown fields
// are ignored.
func decode(body []byte, v any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		body = []byte("{}")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return Errorf(CodeInvalid, "request body is not valid for this hook")
	}
	return nil
}

func (s *server) health(ctx context.Context, _ []byte) (any, error) {
	if s.p.Health != nil {
		return nil, s.p.Health(ctx)
	}
	return nil, nil
}

func (s *server) configChanged(ctx context.Context, body []byte) (any, error) {
	var req ConfigResponse
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	return nil, s.applyConfig(ctx, req.Config, req.ConfigVersion)
}

func (s *server) tick(ctx context.Context, _ []byte) (any, error) {
	if s.p.Tick != nil {
		return nil, s.p.Tick(ctx)
	}
	return nil, nil
}

func checkID(id string) error {
	if !operationIDPattern.MatchString(id) {
		return Errorf(CodeInvalid, "operation_id is required and must match [A-Za-z0-9._-]{1,128}")
	}
	return nil
}

func checkText(field, v string, max int) error {
	if v == "" || len(v) > max {
		return Errorf(CodeInvalid, "%s is required (at most %d bytes)", field, max)
	}
	return nil
}

func (s *server) challenge(body []byte) (DNSChallenge, error) {
	var c DNSChallenge
	if err := decode(body, &c); err != nil {
		return c, err
	}
	for _, err := range []error{checkID(c.OperationID), checkText("fqdn", c.FQDN, maxNameLen), checkText("value", c.Value, maxValueLen)} {
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

func (s *server) dnsPresent(ctx context.Context, body []byte) (any, error) {
	c, err := s.challenge(body)
	if err != nil {
		return nil, err
	}
	return nil, s.p.DNS.Present(ctx, c)
}

func (s *server) dnsCleanup(ctx context.Context, body []byte) (any, error) {
	c, err := s.challenge(body)
	if err != nil {
		return nil, err
	}
	return nil, s.p.DNS.Cleanup(ctx, c)
}

func (s *server) dnsConverge(ctx context.Context, body []byte) (any, error) {
	var req ConvergeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if err := checkID(req.OperationID); err != nil {
		return nil, err
	}
	for _, r := range req.Records {
		if r.Type != "A" && r.Type != "AAAA" && r.Type != "CNAME" {
			return nil, Errorf(CodeInvalid, "record type must be A, AAAA or CNAME")
		}
		for _, err := range []error{checkText("record name", r.Name, maxNameLen), checkText("record value", r.Value, maxValueLen)} {
			if err != nil {
				return nil, err
			}
		}
	}
	res, err := s.p.DNS.Converge(ctx, req)
	if err != nil {
		return nil, err
	}
	if res.Records == nil {
		res.Records = []RecordResult{}
	}
	return res, nil
}

func (s *server) edgeConverge(ctx context.Context, body []byte) (any, error) {
	var req EdgeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if len(req.Hosts) > MaxEdgeHosts {
		return nil, Errorf(CodeInvalid, "more than %d hosts", MaxEdgeHosts)
	}
	for _, h := range req.Hosts {
		if err := checkText("host", h.Host, maxNameLen); err != nil {
			return nil, err
		}
	}
	res, err := s.p.Edge.ConvergeEdge(ctx, req)
	if err != nil {
		return nil, err
	}
	if res.Hosts == nil {
		res.Hosts = []EdgeAnswer{}
	}
	for i := range res.Hosts {
		a := &res.Hosts[i]
		a.Detail = s.clip(a.Detail)
		a.Error = s.clip(a.Error)
	}
	return res, nil
}

// clip removes secret values and cuts a text to MaxText bytes on a rune
// boundary.
func (s *server) clip(text string) string {
	text = strings.ToValidUTF8(s.red.apply(text), "?")
	if len(text) <= MaxText {
		return text
	}
	cut := MaxText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

func (s *server) sign(ctx context.Context, body []byte) (any, error) {
	var req SignRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if err := checkID(req.OperationID); err != nil {
		return nil, err
	}
	if len(req.Domains) == 0 {
		return nil, Errorf(CodeInvalid, "domains is required")
	}
	if err := checkText("csr_pem", req.CSRPEM, MaxBodyBytes); err != nil {
		return nil, err
	}
	return s.p.Certificates.Sign(ctx, req)
}

// serveAction streams an action as newline-delimited JSON (section 7.1).
func (s *server) serveAction(w *h1.ResponseWriter, r *h1.Request, name string) {
	fn, ok := s.p.Actions[name]
	if !ok {
		s.fail(w, Errorf(CodeNotFound, "unknown action"))
		return
	}
	ctx, cancel, body, ok := s.prepare(w, r, h1.MethodPost, actionDeadline)
	if !ok {
		return
	}
	defer cancel()
	var req ActionRequest
	if err := decode(body, &req); err != nil {
		s.respondError(ctx, w, "action/"+name, err)
		return
	}
	if req.Action != "" && req.Action != name {
		s.respondError(ctx, w, "action/"+name, Errorf(CodeInvalid, "action in the body differs from the path"))
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Stream(200)
	lw := &lineWriter{ctx: ctx, w: w, red: s.red}
	_, err := safely(func() (any, error) { return nil, fn(ctx, req.Args, lw) })
	final := ActionLine{Done: true, Set: lw.takeSet(s.red)}
	if err != nil {
		e := s.toError(err)
		Logger(ctx).Warn("action failed", "action", name, "code", string(e.Code), "message", e.Message)
		final = ActionLine{Error: s.clip(e.Message), Code: e.Code}
	}
	lw.finish(final)
}

// takeSet returns the map of SetResult, with secret values removed and every
// text clipped; nil when there is none.
func (l *lineWriter) takeSet(red *redactor) map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.set) == 0 {
		return nil
	}
	out := make(map[string]string, len(l.set))
	for k, v := range l.set {
		out[k] = strings.ToValidUTF8(red.apply(v), "?")
	}
	return out
}

// lineWriter streams the lines of an action. After finish it refuses
// every write, so a goroutine the action left behind cannot touch the
// ResponseWriter once the handler has returned.
type lineWriter struct {
	ctx    context.Context
	w      *h1.ResponseWriter
	red    *redactor
	mu     sync.Mutex
	err    error
	closed bool
	set    map[string]string // SetResult
}

var errActionDone = errors.New("sdk: the action has ended")

// Line implements LineWriter. The text loses configured secret values.
func (l *lineWriter) Line(text string) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	text = l.red.apply(text)
	if len(text) > maxLineBytes {
		text = text[:maxLineBytes]
	}
	return l.write(struct {
		Line string `json:"line"`
	}{strings.ToValidUTF8(text, "?")}, false)
}

// finish writes the last line and closes the writer.
func (l *lineWriter) finish(last ActionLine) { _ = l.write(last, true) }

func (l *lineWriter) write(v any, last bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errActionDone
	}
	l.closed = last
	if l.err != nil {
		return l.err
	}
	b, err := json.Marshal(v)
	if err == nil {
		_, err = l.w.Write(append(b, '\n'))
	}
	if err == nil {
		err = l.w.Flush()
	}
	l.err = err
	return err
}
