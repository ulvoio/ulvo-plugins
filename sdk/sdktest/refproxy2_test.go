package sdktest

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The round 15f-2 part of the reference proxy: passwords with their lock,
// rates, requests in flight, cookie flags, the cache rule, request headers,
// the test control. It is the specification the cases are proven against; the
// real plugins do the same in nginx and HAProxy.

type refExtra struct {
	mu      sync.Mutex
	counts  map[string]int
	inFl    map[string]int
	failing atomic.Bool // the next auth write fails
	lost    atomic.Bool // counters are lost
	throw   atomic.Value
	errMu   sync.Mutex
	errBuf  strings.Builder
	sc      adapter.StatusCounters
	locks   int // distinct clients that failed a password (under mu)
	rates   int // distinct rate counters (under mu)
}

func (x *refExtra) scripts() (bool, string) {
	v, _ := x.throw.Load().(string)
	return v != "", v
}

// bump adds one to a counter and returns the new value.
func (x *refExtra) bump(key string) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.counts == nil || len(x.counts) > 200000 {
		x.counts, x.locks, x.rates = map[string]int{}, 0, 0
	}
	if _, seen := x.counts[key]; !seen && strings.HasPrefix(key, "lock|") {
		// a table for the lock that holds 8,000 clients: past it the zone is full
		// and the status names it
		if x.locks++; x.locks > 8000 {
			x.sc.SetZonesFull("authfail")
		}
	}
	if _, seen := x.counts[key]; !seen && strings.HasPrefix(key, "rate|") {
		// the same for the rate: a table of 8,000 counters (rules2_zones_full_rate)
		if x.rates++; x.rates > 8000 {
			x.sc.SetZonesFull("rate")
		}
	}
	x.counts[key]++
	return x.counts[key]
}

func (x *refExtra) get(key string) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.counts[key]
}

func (x *refExtra) acquire(id string, limit int) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.inFl == nil {
		x.inFl = map[string]int{}
	}
	if x.inFl[id] >= limit {
		return false
	}
	x.inFl[id]++
	return true
}

func (x *refExtra) release(id string) {
	x.mu.Lock()
	x.inFl[id]--
	x.mu.Unlock()
}

// scriptFailed logs the fixed marker (never the text of the failure) and counts it.
func (x *refExtra) scriptFailed() {
	x.sc.ScriptFailure()
	x.errMu.Lock()
	x.errBuf.WriteString("podos-js-fail\n")
	x.errMu.Unlock()
}

// refCtl is the proxy's ProxyTestControl.
type refCtl struct{ p *refProxy }

func (c refCtl) FailNextAuthWrite()   { c.p.x.failing.Store(true) }
func (c refCtl) LoseCounters(on bool) { c.p.x.lost.Store(on) }
func (c refCtl) ThrowInScripts(on bool, text string) {
	if on {
		c.p.x.throw.Store("x" + text) // never empty while on
	} else {
		c.p.x.throw.Store("")
	}
}
func (c refCtl) Stderr() string {
	c.p.x.errMu.Lock()
	defer c.p.x.errMu.Unlock()
	return c.p.x.errBuf.String()
}

var refProxies sync.Map // dir -> *refProxy

// refuse answers a refusal of the proxy: fixed text, no route headers.
func (p *refProxy) refuseWith(w http.ResponseWriter, r *http.Request, route *sdk.ProxyRoute, start time.Time, status int, reason, body string, hdr map[string]string, id string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	for k, v := range hdr {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = fmt.Fprint(w, body)
	host, _ := pathrule.HostKey(r.Host)
	p.addLine(sdk.ProxyLine{ID: route.ID, Time: start.UTC(), Method: r.Method, Host: host, Path: r.URL.Path, Status: status, Reason: reason,
		DurationMS: time.Since(start).Milliseconds(), Client: hostOnlyAddr(r.RemoteAddr), RequestID: id})
}

func needsScripts(r *sdk.ProxyRoute) bool {
	return r.Auth != "" || r.Rate != nil || r.MaxRequests != nil || r.RequestHeaders != nil
}

// guard runs the password and the rate. It reports true when it answered.
func (p *refProxy) guard(w http.ResponseWriter, r *http.Request, route *sdk.ProxyRoute, snap *refSnap, start time.Time, id string) bool {
	x := &p.x
	refuse := func(status int, reason, body string, hdr map[string]string) bool {
		p.refuseWith(w, r, route, start, status, reason, body, hdr, id)
		return true
	}
	if on, _ := x.scripts(); on && needsScripts(route) {
		x.scriptFailed()
		return refuse(503, "", "503 Service Unavailable", nil)
	}
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	k64, k48 := pathrule.ClientKeys(ap.Addr())
	now := time.Now().Unix()
	if route.Auth != "" {
		rec, ok := snap.auth[route.Auth]
		if !ok {
			return refuse(503, "", "503 Service Unavailable", nil)
		}
		wn, left := pathrule.Window(now, 60)
		l64 := fmt.Sprintf("lock|%s|%s|%d", rec.ID, k64, wn)
		l48 := fmt.Sprintf("lock48|%s|%s|%d", rec.ID, k48, wn)
		if x.get(l64) >= 10 || (k48 != "" && x.get(l48) >= 100) {
			return refuse(429, sdk.ReasonPassword, "429 Too Many Requests", map[string]string{"Retry-After": fmt.Sprint(left), "Cache-Control": "no-store"})
		}
		user, cred, kind := pathrule.BasicCredentials(r.Header.Get("Authorization"))
		good := kind == pathrule.CredOK && pathrule.VerifyBasic(rec, user, cred)
		if !good {
			reason := sdk.ReasonPassword
			if kind != pathrule.CredNone {
				reason = sdk.ReasonPasswordWrong
				x.bump(l64)
				if k48 != "" {
					x.bump(l48)
				}
			}
			return refuse(401, reason, "401 Unauthorized", map[string]string{
				"WWW-Authenticate": fmt.Sprintf(`Basic realm="%s", charset="UTF-8"`, rec.Realm), "Cache-Control": "no-store"})
		}
	}
	if rt := route.Rate; rt != nil {
		wn, left := pathrule.Window(now, rt.PerSeconds)
		if x.bump(fmt.Sprintf("rate|%s|%s|%d|%d", rt.ID, k64, rt.PerSeconds, wn)) > rt.Requests {
			return refuse(429, sdk.ReasonRate, "429 Too Many Requests", map[string]string{"Retry-After": fmt.Sprint(left), "Cache-Control": "no-store"})
		}
	}
	return false
}

// answerFilters are the cookie flags and the cache rule on the answer.
func (p *refProxy) answerFilters(h http.Header, route *sdk.ProxyRoute) {
	broken, _ := p.x.scripts()
	if c := route.Cookies; c != nil {
		lines := h.Values("Set-Cookie")
		if broken {
			p.x.scriptFailed()
			p.x.sc.CookieFilterFailed(1)
			h.Del("Set-Cookie")
			if route.Auth != "" {
				h.Set("Cache-Control", "no-store")
			}
			return
		}
		if len(lines) > 0 {
			var out []string
			for _, l := range lines {
				if f, ok := pathrule.CookieFlags(l, pathrule.Cookies{Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite}); ok {
					out = append(out, f)
				} else {
					p.x.sc.CookieLinesRemoved(1)
				}
			}
			h.Del("Set-Cookie")
			for _, l := range out {
				h.Add("Set-Cookie", l)
			}
		}
	}
	if route.Auth != "" {
		v, ok := h["Cache-Control"]
		h.Set("Cache-Control", pathrule.CacheControlPrivate(strings.Join(v, ", "), ok))
	}
}

// changeRequestHeaders applies the route's plan to the request toward the backend.
func changeRequestHeaders(h http.Header, rh *sdk.ProxyReqHeaders) {
	for _, c := range adapter.ReqHeaderPlan(rh) {
		switch c.Action {
		case adapter.ReqSet:
			h.Set(c.Slot.Name, c.Value)
		case adapter.ReqRemove:
			h.Del(c.Slot.Name)
		}
	}
}
