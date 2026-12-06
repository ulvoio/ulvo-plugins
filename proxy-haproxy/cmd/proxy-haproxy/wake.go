package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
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

// wakePollMS is how often a waiter looks at the lead's result.
const wakePollMS = 100

// wakeLeaseSeconds is how long the lead's stamp is good for: a call to the hub
// lasts at most this long, and a lead whose stamp is a second older is taken
// to be gone (its visitor left).
const wakeLeaseSeconds = 5

// maxWakeSeconds bounds a route's wait (the longest `timeout client` the core
// allows is far above it; a longer wait is a table refused).
const maxWakeSeconds = 300

const wakeLuaSrc = `
local WAKE_REASONS = { wake_timeout = true, wake_refused = true, busy = true }

-- Round 11b: ONE call to the hub for each route (the lead); the other held
-- requests of the route wait in Lua for its result. The bounds the hub keeps
-- for nginx are kept here (256 a route, 128 a group, 512 in all): the hub sees
-- one caller a route. A held request is a slot with its own deadline (seconds
-- + 3). A visitor who leaves cannot be told (HAProxy ends the coroutine), so
-- its slot is freed at its deadline, by a sweep that runs only when a bound is
-- reached and when the count is read (ulvo wake): the place is kept until the
-- wake ends, as the hub kept it.
local WK_ROUTE, WK_GROUP, WK_TOTAL, WK_POLL_MS, WK_LEASE = @ROUTE@, @GROUP@, @TOTAL@, @POLL@, @LEASE@
local wk_routes, wk_groups, wk_flights = {}, {}, {}
local wk_total, wk_tok = 0, 0
local wk_min = math.huge -- never later than the earliest slot deadline: no sweep before it

local function wk_now()
  local t = core.now()
  return t.sec + t.usec / 1e6
end

local function wk_release(id, r, tok)
  if r.dl[tok] == nil then return end
  r.dl[tok] = nil
  r.n, wk_total = r.n - 1, wk_total - 1
  if r.g ~= "" then
    local n = (wk_groups[r.g] or 1) - 1
    wk_groups[r.g] = n > 0 and n or nil
  end
  if r.n == 0 then wk_routes[id] = nil end
end

local function wk_sweep(now)
  -- a flight whose lead stopped renewing its stamp (its visitor left) is stale
  for id, f in pairs(wk_flights) do
    if f.dl + 1 < now then wk_flights[id] = nil end
  end
  if now < wk_min then return end
  local m = math.huge
  for id, r in pairs(wk_routes) do
    for tok, d in pairs(r.dl) do
      if d < now then wk_release(id, r, tok) elseif d < m then m = d end
    end
  end
  wk_min = m
end

-- wk_flight_done cuts the places of a route whose flight is done to one second
-- from now: the waiters that joined it release themselves within 100 ms; the
-- places of the visitors that left would else keep the counts up to their
-- deadlines (seconds + 3) after the service woke.
local function wk_flight_done(id, now)
  local r = wk_routes[id]
  if not r then return end
  for tok, d in pairs(r.dl) do
    if d > now + 1 then r.dl[tok] = now + 1 end
  end
  if wk_min > now + 1 then wk_min = now + 1 end
end

local function wk_full(id, g)
  local r = wk_routes[id]
  return (r and r.n >= WK_ROUTE) or wk_total >= WK_TOTAL or (g ~= "" and (wk_groups[g] or 0) >= WK_GROUP)
end

-- wk_admit takes a place, or returns nil when a bound is reached (busy).
local function wk_admit(id, g, deadline, now)
  if wk_full(id, g) then
    wk_sweep(now)
    if wk_full(id, g) then return nil end
  end
  local r = wk_routes[id]
  if not r then
    r = { n = 0, g = g, dl = {} }
    wk_routes[id] = r
  end
  wk_tok = wk_tok + 1
  r.dl[wk_tok] = deadline
  if deadline < wk_min then wk_min = deadline end
  r.n, wk_total = r.n + 1, wk_total + 1
  if g ~= "" then wk_groups[g] = (wk_groups[g] or 0) + 1 end
  return wk_tok, r
end

core.register_cli({ "ulvo", "wake" }, "ulvo wake : the requests held for each route", function(applet)
  wk_sweep(wk_now())
  for id, r in pairs(wk_routes) do applet:send(string.format("%s=%d\n", id, r.n)) end
end)

-- The lead's calls to the hub, one at a time, for the whole wait: the answer is
-- only read as 200 or not. A call lasts at most WK_LEASE seconds (the hub joins
-- the start in progress, so the next call asks for the same wake); each round
-- renews the flight's stamp f.dl. A lead that is dropped cannot renew it: the
-- waiters find it by the stamp (S1), the code of a coroutine's end is not
-- needed.
local function wk_call(id, dst, f)
  while true do
    local t0 = wk_now()
    local left = f.fin - t0
    local span = left < WK_LEASE and left or WK_LEASE
    f.dl = t0 + span
    local res = core.httpclient():get{ url = "http://wake/wake?id=" .. id, dst = dst, timeout = math.ceil(span * 1000) }
    if res.status == 200 then return true, nil end
    if res.status == 503 then
      local r = res.headers["ulvo-reason"]
      r = r and r[0]
      return false, WAKE_REASONS[r] and r or "wake_refused"
    end
    if res.status == 504 or res.status == 0 then
      -- httpclient's own answer when the hub did not answer in time (3.4.9: 504)
      local now = wk_now()
      if now - t0 < span * 0.9 or now >= f.fin then return false, "wake_timeout" end
    else
      return false, "wake_refused"
    end
  end
end

-- wk_wait holds one request: it returns ok and the reason of a no.
local function wk_wait(id, g, secs, dst)
  local now = wk_now()
  local deadline = now + secs + @SLACK@
  local tok, r = wk_admit(id, g, deadline, now)
  if not tok then return false, "busy" end
  local f = wk_flights[id]
  while true do
    now = wk_now()
    if f and f.done then
      wk_release(id, r, tok)
      return f.ok, f.reason
    end
    if now > deadline then
      wk_release(id, r, tok)
      return false, "wake_timeout"
    end
    -- no lead, a lead that ended without a result (f.free), or one that is
    -- overdue (its visitor left): the next waiter that wakes becomes the lead,
    -- and its wait ends at its own deadline
    if f == nil or f.free or f.dl + 1 < now then
      local cur = wk_flights[id]
      if cur ~= nil and cur ~= f then
        f = cur
      else
        f = { dl = now + WK_LEASE, fin = deadline }
        wk_flights[id] = f
        local called, ok, reason = pcall(wk_call, id, dst, f)
        if wk_flights[id] == f then wk_flights[id] = nil end
        if not called then
          f.free = true
          wk_release(id, r, tok)
          error(ok) -- the action failed: guarded counts it, the rule after it answers 503
        end
        f.ok, f.reason, f.done = ok, reason, true
        wk_flight_done(id, wk_now())
        wk_release(id, r, tok)
        return ok, reason
      end
    else
      core.msleep(WK_POLL_MS)
    end
  end
end

-- txn.id is the route, txn.wks its record from wake.map ("seconds;group in
-- hex"), txn.wkd the destination of the hub.
core.register_action("ulvo_wake", { "http-req" }, guarded("wake", function(txn)
  local id, dst = txn:get_var("txn.id"), txn:get_var("txn.wkd")
  local rec = txn:get_var("txn.wks")
  local s, g
  if type(rec) == "string" then s, g = rec:match("^(%d+);(%x*)$") end
  local secs = tonumber(s)
  if type(id) ~= "string" or #id > 128 or not id:find("^[A-Za-z0-9_.-]+$") or type(dst) ~= "string" or not secs or secs < 1 then
    error("ulvo: no wake record")
  end
  local ok, reason = wk_wait(id, g, secs, dst)
  if ok then
    txn:set_var("txn.wk_ok", 1) -- the last statement: see the note in lua.go
    return
  end
  txn:set_var("txn.n", reason)
end))
`

// wakeLua is appended to the script (lua.go).
var wakeLua = strings.NewReplacer("@SLACK@", fmt.Sprint(wakeCallSlack), "@ROUTE@", fmt.Sprint(adapter.MaxParkedPerRoute),
	"@GROUP@", fmt.Sprint(adapter.MaxParkedPerGroup), "@TOTAL@", fmt.Sprint(adapter.MaxParked), "@POLL@", fmt.Sprint(wakePollMS), "@LEASE@", fmt.Sprint(wakeLeaseSeconds)).Replace(wakeLuaSrc)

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

// wakeRecord is the value of a route's line in wake.map: the wait in seconds
// and the project's group (opaque, so in hex: nothing in it can break the line
// or the script's pattern). The group is compared, never read.
func wakeRecord(secs int, group string) string { return fmt.Sprintf("%d;%x", secs, group) }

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

// wakeGauges adds the requests held in the script to the in-flight gauge of
// their routes: a held request has no backend session yet, so HAProxy's count
// has not seen it. The count is the script's (`ulvo wake`, "id=n" lines); the
// hub sees one caller a route.
//
// An unknown gauge stays unknown: nil in, nil out, and nil when the count
// cannot be read whole (the core takes a partial map for a known one).
func (p *proxy) wakeGauges(g map[string]int) map[string]int {
	if g == nil {
		return nil
	}
	p.mu.Lock()
	n := len(p.wakeIDs)
	p.mu.Unlock()
	if n == 0 {
		return g
	}
	// At most 512 routes are held (one place at least each), a line is an id of
	// 128 bytes, "=", 3 digits and a newline: 68 096 bytes. The cap is above it,
	// so a reply that fills the cap was cut and is an error.
	reply, err := p.rc.do("ulvo wake", "", wakeReplyCap)
	if err != nil || len(reply) >= wakeReplyCap {
		return nil
	}
	for held, n := range parseWakeHeld(reply) {
		g[held] += n
	}
	return g
}

const wakeReplyCap = 128 << 10

// parseWakeHeld reads the lines "id=n" of `ulvo wake`; a line that is not one
// is left out.
func parseWakeHeld(reply string) map[string]int {
	out := map[string]int{}
	for _, l := range strings.Fields(reply) {
		id, v, ok := strings.Cut(l, "=")
		n, err := strconv.Atoi(v)
		if !ok || err != nil || n <= 0 || id == "" {
			continue
		}
		out[id] = n
	}
	return out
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
