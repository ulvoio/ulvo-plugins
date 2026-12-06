package sdktest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The cases of round 11a (PROTOCOL.md 13.13, "wake"): a plugin that declares
// the feature "wake" parks a request of a route that has Wake and no backend,
// calls the core on /proxy/wake once, and forwards the held requests to the
// backend of the table the core's answer waited for. A plugin that does not
// declare it skips the cases, with the reason printed.

// RunProxyWake runs the group "wake" alone.
func RunProxyWake(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyWakeCases)
}

// ProxyWakeCases lists the names of the cases of the group "wake".
func ProxyWakeCases() []string { return caseNames(proxyWakeCases) }

var proxyWakeCases = []pcase{
	{"wake_holds_and_forwards", caseWakeHolds},
	{"wake_many_at_once_one_call", caseWakeMany},
	{"wake_refused_is_503", caseWakeRefused},
	{"wake_timeout_is_503", caseWakeTimeout},
	{"wake_post_body_arrives_whole", caseWakePost},
	{"wake_rule_runs_before_the_hold", caseWakeRuleFirst},
	{"wake_visitor_cannot_send_ulvo_backend", caseWakeVisitorHeader},
}

const wakeHost = "sleepy.example.test"

// OnWake sets what the fake core answers to POST /proxy/wake. fn runs on the
// request's goroutine and may call ProxyApply; nil answers a refusal.
func (c *Core) OnWake(fn func(id string) sdk.ProxyWakeAnswer) {
	c.mu.Lock()
	c.px.wakeFn = fn
	c.mu.Unlock()
}

// WakeCalls are the route ids of the wake calls so far.
func (c *Core) WakeCalls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.px.wakeCalls)
}

// proxyWake serves POST /proxy/wake: the id must be a route of the tables in
// force, else 404.
func (c *Core) proxyWake(w http.ResponseWriter, body []byte) {
	var req sdk.ProxyWakeRequest
	if err := json.Unmarshal(body, &req); err != nil || req.ID == "" {
		c.invalid(w, "no route id")
		return
	}
	c.mu.Lock()
	known := c.px.routes[req.ID]
	if known {
		c.px.wakeCalls = append(c.px.wakeCalls, req.ID)
	}
	fn := c.px.wakeFn
	c.mu.Unlock()
	if !known {
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "no such route"))
		return
	}
	ans := sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeRefused, Message: "no wake function"}
	if fn != nil {
		ans = fn(req.ID)
	}
	switch {
	case ans.Ready:
		c.reply(w, 200, ans)
	case ans.Reason == sdk.ReasonWakeTimeout:
		c.reply(w, 504, ans)
	default:
		c.reply(w, 503, ans)
	}
}

// wakeFix is a sleeping route: Wake, no backend; the fake core wakes it after
// delay by applying the same table with the backend.
type wakeFix struct {
	t       *testing.T
	f       *pfx
	b       *backend
	route   sdk.ProxyRoute
	hosts   []sdk.ProxyHost
	auth    []sdk.ProxyAuthRecord
	scheme  string
	asleep  sdk.ProxyTable
	applyMu sync.Mutex
}

func newWakeFix(t *testing.T, f *pfx, h http.HandlerFunc, extra ...string) *wakeFix {
	t.Helper()
	f.needFeatures(t, append([]string{sdk.FeatureWake}, extra...)...)
	w := &wakeFix{t: t, f: f, scheme: "http"}
	w.b = newBackend(t, "woken", h)
	w.route = rt("r-sleepy", wakeHost, "/")
	w.route.Wake, w.route.WakeSeconds, w.route.WakeGroup = true, 8, "p-test"
	return w
}

// start applies the sleeping table.
func (w *wakeFix) start() {
	w.t.Helper()
	w.asleep = w.f.table(w.hosts, w.route)
	w.asleep.Auth = w.auth
	w.f.apply(w.asleep)
}

// wakeUp is the fake core's answer: after delay, apply the table with the
// backend, then say ready.
func (w *wakeFix) wakeUp(delay time.Duration) func(string) sdk.ProxyWakeAnswer {
	return func(id string) sdk.ProxyWakeAnswer {
		time.Sleep(delay)
		up := w.route
		up.Wake = false
		up.Backends = []sdk.ProxyBackend{{Addr: w.b.addr, Weight: 1}}
		tbl := w.f.table(w.hosts, up)
		tbl.Auth = w.auth
		w.applyMu.Lock()
		defer w.applyMu.Unlock()
		ctx, cancel := context30()
		defer cancel()
		if _, err := w.f.core.ProxyApply(ctx, tbl); err != nil {
			return sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeRefused, Message: err.Error()}
		}
		return sdk.ProxyWakeAnswer{Ready: true}
	}
}

func (w *wakeFix) get(path string, h http.Header) (*answer, error) {
	return w.f.do(w.f.client(false), "GET", w.scheme, wakeHost, path, h, nil)
}

// lineReason waits for the access line of the route with the status and
// returns its reason.
func (w *wakeFix) lineReason(status int) string {
	w.t.Helper()
	var reason string
	waitUntil(w.t, 15*time.Second, fmt.Sprintf("an access line with status %d", status), func() bool {
		for _, l := range w.f.core.ProxyLines("r-sleepy") {
			if l.Method != "" && l.Status == status {
				reason = l.Reason
				return true
			}
		}
		return false
	})
	return reason
}

// failed checks the visitor's answer to a wake that did not work: the same
// bytes in every plugin.
func (w *wakeFix) failed(a *answer, err error, reason string) {
	w.t.Helper()
	if err != nil {
		w.t.Fatalf("the request got no answer: %v", err)
	}
	if a.StatusCode != 503 || a.Header.Get("Retry-After") != "5" || strings.TrimSpace(string(a.Body)) != "service unavailable" {
		w.t.Fatalf("want 503, Retry-After 5 and \"service unavailable\"; got %d, Retry-After %q, body %q", a.StatusCode, a.Header.Get("Retry-After"), a.Body)
	}
	if got := w.lineReason(503); got != reason {
		w.t.Fatalf("access reason %q, want %q", got, reason)
	}
}

// caseWakeHolds: a request to a route with Wake and no backend is held, the
// core is called once with the route's id, and the request is answered by the
// backend of the table that the core's answer waited for.
func caseWakeHolds(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil)
	w.start()
	f.core.OnWake(w.wakeUp(700 * time.Millisecond))
	began := time.Now()
	a, err := w.get("/hello?x=1", nil)
	took := time.Since(began)
	if err != nil || a.StatusCode != 200 || string(a.Body) != "woken" {
		t.Fatalf("held request: %v %v", a, err)
	}
	if took < 600*time.Millisecond {
		t.Fatalf("answered after %v: the request was not held until the table with the backend was applied", took)
	}
	if got := f.core.WakeCalls(); len(got) != 1 || got[0] != "r-sleepy" {
		t.Fatalf("wake calls %v, want one for r-sleepy", got)
	}
	if s := w.b.last(); s.Path != "/hello" || s.Query != "x=1" || s.Header.Get("Ulvo-Backend") != "" {
		t.Fatalf("the backend saw %+v", s)
	}
	// awake now: a second request is not held and does not call the core
	if a, err = w.get("/", nil); err != nil || a.StatusCode != 200 || len(f.core.WakeCalls()) != 1 {
		t.Fatalf("second request: %v %v, calls %v", a, err, f.core.WakeCalls())
	}
}

// caseWakeMany: 20 requests at once make one call and all are answered 200.
func caseWakeMany(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil)
	w.start()
	f.core.OnWake(w.wakeUp(1200 * time.Millisecond))
	const n = 20
	codes := make([]int, n)
	bodies := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a, err := w.get(fmt.Sprintf("/m%d", i), nil); err == nil {
				codes[i], bodies[i] = a.StatusCode, string(a.Body)
			}
		}()
	}
	wg.Wait()
	for i := range codes {
		if codes[i] != 200 || bodies[i] != "woken" {
			t.Fatalf("request %d: %d %q", i, codes[i], bodies[i])
		}
	}
	if got := f.core.WakeCalls(); len(got) != 1 {
		t.Fatalf("%d wake calls for %d requests at once, want 1", len(got), n)
	}
	if w.b.count() != n {
		t.Fatalf("the backend saw %d requests, want %d", w.b.count(), n)
	}
}

// caseWakeRefused: the core refuses: the visitor gets 503 with Retry-After 5
// and the access reason wake_refused; no backend is dialled.
func caseWakeRefused(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil)
	w.start()
	f.core.OnWake(func(string) sdk.ProxyWakeAnswer {
		return sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeRefused, Message: "no room"}
	})
	a, err := w.get("/", nil)
	w.failed(a, err, sdk.ReasonWakeRefused)
	if w.b.count() != 0 {
		t.Fatalf("the backend saw %d requests", w.b.count())
	}
}

// caseWakeTimeout: the core answers wake_timeout: 503, Retry-After 5, reason
// wake_timeout.
func caseWakeTimeout(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil)
	w.start()
	f.core.OnWake(func(string) sdk.ProxyWakeAnswer {
		time.Sleep(500 * time.Millisecond)
		return sdk.ProxyWakeAnswer{Reason: sdk.ReasonWakeTimeout, Message: "not ready"}
	})
	a, err := w.get("/", nil)
	w.failed(a, err, sdk.ReasonWakeTimeout)
}

// caseWakePost: a 5 MiB POST sent to a sleeping route arrives whole.
func caseWakePost(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, func(rw http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		fmt.Fprintf(rw, "%d %s", n, hex.EncodeToString(h.Sum(nil)))
	})
	w.start()
	f.core.OnWake(w.wakeUp(800 * time.Millisecond))
	body := bytes.Repeat([]byte("0123456789abcdef"), 5<<16) // 5 MiB
	sum := sha256.Sum256(body)
	a, err := f.do(f.client(false), "POST", "http", wakeHost, "/upload", hdr("Content-Type", "application/octet-stream"), bytes.NewReader(body))
	want := fmt.Sprintf("%d %s", len(body), hex.EncodeToString(sum[:]))
	if err != nil || a.StatusCode != 200 || string(a.Body) != want {
		t.Fatalf("held POST: %v, %v, want %s", a, err, want)
	}
	if got := f.core.WakeCalls(); len(got) != 1 {
		t.Fatalf("wake calls %v", got)
	}
}

// caseWakeRuleFirst: a route with a password: a request without it or with a
// wrong one is refused 401 and never wakes the service; the right one does.
func caseWakeRuleFirst(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil, sdk.FeaturePassword)
	fx := newAuthFix("/", "alice")
	w.route = withAuth(w.route, fx)
	w.hosts = []sdk.ProxyHost{f.tlsHost(wakeHost, true, false)}
	w.auth = []sdk.ProxyAuthRecord{fx.record()}
	w.scheme = "https"
	w.start()
	f.core.OnWake(w.wakeUp(300 * time.Millisecond))
	for _, h := range []http.Header{nil, hdr("Authorization", fx.wrong(fx.user(0)))} {
		a, err := w.get("/", h)
		if err != nil || a.StatusCode != 401 {
			t.Fatalf("without the password: %v %v, want 401", a, err)
		}
	}
	if got := f.core.WakeCalls(); len(got) != 0 {
		t.Fatalf("a refused visitor woke the service: %v", got)
	}
	a, err := w.get("/", hdr("Authorization", fx.auth(fx.user(0))))
	if err != nil || a.StatusCode != 200 || string(a.Body) != "woken" {
		t.Fatalf("with the password: %v %v", a, err)
	}
	if got := f.core.WakeCalls(); len(got) != 1 {
		t.Fatalf("wake calls %v, want one", got)
	}
}

// caseWakeVisitorHeader: a visitor's Ulvo-Backend header (or Ulvo-Reason) is
// refused as every Ulvo- header is, never obeyed; nothing is dialled or woken.
func caseWakeVisitorHeader(t *testing.T, f *pfx) {
	w := newWakeFix(t, f, nil)
	evil := newBackend(t, "evil", nil)
	w.start()
	f.core.OnWake(w.wakeUp(200 * time.Millisecond))
	for _, name := range []string{"Ulvo-Backend", "Ulvo-Reason"} {
		a, err := w.get("/", hdr(name, evil.addr))
		if err != nil || a.StatusCode != 400 {
			t.Fatalf("%s from a visitor: %v %v, want 400", name, a, err)
		}
	}
	if got := f.core.WakeCalls(); len(got) != 0 || evil.count() != 0 {
		t.Fatalf("wake calls %v, evil backend saw %d", got, evil.count())
	}
	a, err := w.get("/", nil)
	if err != nil || a.StatusCode != 200 || string(a.Body) != "woken" || evil.count() != 0 {
		t.Fatalf("after: %v %v, evil saw %d", a, err, evil.count())
	}
}
