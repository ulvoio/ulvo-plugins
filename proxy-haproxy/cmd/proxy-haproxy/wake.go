package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Scale to zero (round 11a, protocol 13.17). A route with Wake and no backend
// is a line of the map wake.map (route ID, wake seconds). A request of such a
// route is HELD in the frontend by the Lua action ulvo_wake, which asks the
// adapter's wake hub over its Unix socket (core.httpclient, `dst = unix@...`,
// checked on 3.4.9: no loopback listener is needed) and lets the request go on
// when the hub answers 200. The hub answers only after the proxy has applied a
// table with a backend for the route, so `use_backend r_<id>` finds a server.
//
// The hub's answer is a yes or a no. The Ulvo-Backend header it carries is never
// read: the server is the one the table gave the backend (R5). The visitor's
// answer on a no (and on any failure of the action, which fails CLOSED like every
// gate here: txn.wk_ok is the last statement of the success path) is the same
// bytes as nginx's: 503 "service unavailable", Retry-After 5, and the reason
// in txn.n for the access line (wake_timeout, wake_refused, busy).
//
// Memory (R3, trial stage-11-trial/hap/RESULT.md): a held request costs about
// 3.6 KiB of the script's tune.lua.maxmem (4 MiB). 512 held (the hub's whole
// cap) and the other actions at their caps together need about 2.7 MiB, so the
// hub's cap stays 512 here; TestWakeHoldAtTheCap holds the combination.

// wakeSock is where the hub listens (the hub's file name in the proxy's
// private directory). The one place the action's destination is made from.
func (l layout) wakeSock() string { return l.Dir + "/" + adapter.WakeSocket }

// wakeCallSlack is added to the route's wake seconds for the call's own timeout:
// the hub answers at the latest at wake_seconds, so this is "the hub is gone".
const wakeCallSlack = 3

// maxWakeSeconds bounds a route's wait (the longest `timeout client` the core
// allows is far above it; a longer wait is a table refused).
const maxWakeSeconds = 300

const wakeLuaSrc = `
local WAKE_REASONS = { wake_timeout = true, wake_refused = true, busy = true }

-- txn.id is the route, txn.wks its wait in seconds (from wake.map), txn.wkd the
-- destination of the hub. The answer of the hub is only read as 200 or not.
core.register_action("ulvo_wake", { "http-req" }, guarded("wake", function(txn)
  local id, dst = txn:get_var("txn.id"), txn:get_var("txn.wkd")
  local secs = tonumber(txn:get_var("txn.wks"))
  if type(id) ~= "string" or not id:find("^[A-Za-z0-9][A-Za-z0-9_-]*$") or type(dst) ~= "string" or not secs or secs < 1 then
    error("ulvo: no wake record")
  end
  local res = core.httpclient():get{ url = "http://wake/wake?id=" .. id, dst = dst, timeout = (secs + @SLACK@) * 1000 }
  if res.status == 200 then
    txn:set_var("txn.wk_ok", 1) -- the last statement: see the note in lua.go
    return
  end
  local reason = "wake_refused"
  if res.status == 503 then
    local r = res.headers["ulvo-reason"]
    r = r and r[0]
    if WAKE_REASONS[r] then reason = r end
  elseif res.status == 504 or res.status == 0 then
    reason = "wake_timeout" -- httpclient's own answer when the hub did not answer in time (3.4.9: 504)
  end
  txn:set_var("txn.n", reason)
end))
`

// wakeLua is appended to the script (lua.go).
var wakeLua = strings.Replace(wakeLuaSrc, "@SLACK@", fmt.Sprint(wakeCallSlack), 1)

// wakeRules writes the hold into a frontend: after the rules and the busy
// check, before use_backend. The first rule reads the wait, the action holds,
// and the last rule is the fail-closed answer (also when the action failed
// before it could set anything).
func wakeRules(r func(string), l layout) {
	wk := `{ var(txn.wks) -m found }`
	r(fmt.Sprintf(`http-request set-var(txn.wks) var(txn.id),map_str(%s)`, l.mapPath("wake")))
	r(fmt.Sprintf(`http-request set-var(txn.wkd) str("unix@%s") if %s`, l.wakeSock(), wk))
	r(`http-request lua.ulvo_wake if ` + wk)
	r(`http-request set-var(txn.n) str(wake_refused) if ` + wk + ` !{ var(txn.wk_ok) -m found } !{ var(txn.n) -m found }`)
	r(`http-request return status 503 content-type text/plain string "service unavailable\n" hdr Retry-After 5 if ` + wk + ` !{ var(txn.wk_ok) -m found }`)
}

// wakeSeconds is the wait of a route: the table's value, 30 when it has none.
func wakeSeconds(s int) (int, error) {
	if s < 0 || s > maxWakeSeconds {
		return 0, fmt.Errorf("wake_seconds %d is out of range", s)
	}
	if s == 0 {
		return sdk.DefaultWakeSeconds, nil
	}
	return s, nil
}

// hubRoutes is what the hub is told after a table is applied: by route ID, the
// wake flag as the table sent it (on a route that is not closed), the wait and
// the addresses of the backends as this proxy dials them. The hub decides from
// this table alone (R5), never from a header of the visitor or of an answer.
func hubRoutes(m *model) map[string]adapter.WakeRoute {
	out := make(map[string]adapter.WakeRoute, len(m.Routes))
	for id, rt := range m.Routes {
		if !rt.WakeSent && len(rt.Backends) == 0 {
			continue
		}
		wr := adapter.WakeRoute{Wake: rt.WakeSent, Seconds: rt.WakeSeconds, Group: rt.WakeGroup}
		for _, b := range rt.Backends {
			wr.Backends = append(wr.Backends, b.Addr)
		}
		out[id] = wr
	}
	return out
}

// proxyWaker is the hub's call to the core: the client of the last table's
// call (the plugin's own, valid while the core is there).
type proxyWaker struct{ p *proxy }

func (w proxyWaker) ProxyWake(ctx context.Context, id string) (sdk.ProxyWakeAnswer, error) {
	c := w.p.client()
	if c == nil {
		return sdk.ProxyWakeAnswer{}, errors.New("no table applied yet: no client of the core")
	}
	return c.ProxyWake(ctx, id)
}

// startHub starts the wake hub of this proxy. The hub's socket is in the proxy's
// directory (0600, made by the hub); it ends with the proxy.
func (p *proxy) startHub() {
	p.hub = adapter.NewWakeHub(p.l.Dir, proxyWaker{p})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-p.stop
		cancel()
	}()
	go func() {
		if err := p.hub.Serve(ctx); err != nil {
			p.log.Error("the wake hub stopped", "error", err.Error())
		}
	}()
}

// wakeGauges adds the requests the hub holds to the in-flight gauge of their
// routes: a held request has no backend session yet, so HAProxy's count has
// not seen it.
func (p *proxy) wakeGauges(g map[string]int) map[string]int {
	p.mu.Lock()
	ids := p.wakeIDs
	p.mu.Unlock()
	if len(ids) == 0 || p.hub == nil {
		return g
	}
	if g == nil {
		g = map[string]int{}
	}
	for _, id := range ids {
		if n := p.hub.Parked(id); n > 0 {
			g[id] += n
		}
	}
	return g
}

// wakeIDsOf lists the routes the hub may park requests of.
func wakeIDsOf(m *model) []string {
	var ids []string
	for id, rt := range m.Routes {
		if rt.WakeSent {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}
