package main

import (
	"strconv"
	"strings"
)

// ulvoLua is the one fixed Lua file of the configuration (written beside the
// maps, loaded by `lua-load`). Matching, the cleaned path, rewrite and the
// limits are plain HAProxy configuration; Lua does only what a configuration
// written once cannot: a header NAME and a status that come from a map record,
// and the address check against a list of ranges. Each action runs only for a
// request whose route has the field (the rule that calls it tests the record's
// variable first), so a route without rule fields never enters Lua.
//
// The records are those of rules.go. Parsed records are cached by their text.
// Each of the three caches is bounded by an estimate of the BYTES it holds (the
// text of the key and of the parsed form, luaCacheBytes), not by a count: a
// record may be 24 KiB and a range costs ten times its text. The cache is
// emptied when the next record does not fit; a record that alone is over the
// bound is parsed for the request and not kept. The bound, not the table, is
// what sizes tune.lua.maxmem (luaMaxMemMiB, TestLuaMemoryAtTheCaps measures it
// with a table of the largest records).
//
// Fail closed (round 15f-1, M3). HAProxy goes on with the next rule when a Lua
// action fails, which for a gate is a pass. So every action that must not fail
// open does its work first and sets a marker variable as its LAST statement
// (txn.ok for the gate, txn.hok for the headers); the configuration answers 503
// when the record's variable is there and the marker is not. ulvo_answer ends
// the transaction itself, so its failure is "the rule after it was reached".
// Anything unexpected is an error() here: a record that does not parse, a peer
// that is not an address, a missing variable.
//
// Licence: the Lua text of the script (ulvoLuaSrc here, ulvoLuaSrc2 in
// lua2.go, wakeLuaSrc in wake.go and the test hooks' Lua) is under the MIT
// licence, not Apache 2.0 like the Go code around it. HAProxy is GPL, and a
// script that calls its Lua API may be read as linked to it; MIT is compatible
// with every version of the GPL (owner, 2026-12-07). The script carries the
// SPDX line of luaLicense, and the image carries the text in
// /usr/share/licenses/ulvo-lua-MIT.txt.
const luaCacheBytes = 262144

// luaLicense opens the written script.
const luaLicense = "-- SPDX-License-Identifier: MIT\n-- Copyright 2026 ulvo.io. Licence text: /usr/share/licenses/ulvo-lua-MIT.txt\n"

// luaMaxMemMiB is tune.lua.maxmem. See TestLuaMemoryAtTheCaps for the numbers.
const luaMaxMemMiB = 4

var ulvoLua = luaLicense + strings.Replace(ulvoLuaSrc, "@CACHE_BYTES@", strconv.Itoa(luaCacheBytes), 1) + strings.Replace(ulvoLuaSrc2, "@TESTHOOK@", testLuaHook, 1) + wakeLua + testLuaExtra // lua2.go: round 15f-2; wake.go: round 11a

const ulvoLuaSrc = `local CACHE_BYTES = @CACHE_BYTES@

local function unpct(s)
  return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end

local function split(s, sep)
  local t = {}
  for part in (s .. sep):gmatch("(.-)" .. sep) do t[#t + 1] = part end
  return t
end

-- parse(key) returns the parsed record and the estimated bytes of key and value.
local function memo(parse)
  local cache, used = {}, 0
  return function(key)
    if type(key) ~= "string" then error("ulvo: no record") end
    local v = cache[key]
    if v ~= nil then return v end
    local cost
    v, cost = parse(key)
    if cost <= CACHE_BYTES then
      if used + cost > CACHE_BYTES then cache, used = {}, 0 end
      cache[key], used = v, used + cost
    end
    return v
  end
end

-- A table with its two slots and two strings is about 150 bytes in Lua 5.4.
local UNIT = 160

local function ranges(s)
  local t = {}
  if s ~= "" then
    for _, item in ipairs(split(s, ",")) do
      local h, b = item:match("^(%x+)/(%d+)$")
      b = tonumber(b)
      if not h or (#h ~= 8 and #h ~= 32) or b > #h * 4 then error("ulvo: bad range") end
      t[#t + 1] = { h:upper(), b }
    end
  end
  return t
end

local addrs = memo(function(rec)
  local f = split(rec, ";")
  if #f ~= 3 then error("ulvo: bad address record") end
  local a = { allow = ranges(f[2]), deny = ranges(f[3]) }
  return a, 2 * #rec + UNIT * (#a.allow + #a.deny + 1)
end)

local function inrange(peer, r)
  local h, bits = r[1], r[2]
  if #h ~= #peer then return false end
  local full = bits // 4
  if peer:sub(1, full) ~= h:sub(1, full) then return false end
  local rem = bits % 4
  if rem == 0 then return true end
  local mask = (0xF << (4 - rem)) & 0xF
  return (tonumber(peer:sub(full + 1, full + 1), 16) & mask) == (tonumber(h:sub(full + 1, full + 1), 16) & mask)
end

local function anyrange(list, peer)
  for _, r in ipairs(list) do
    if inrange(peer, r) then return true end
  end
  return false
end

-- The peer is src,hex: 4 or 16 bytes, as 8 or 32 hex digits. Anything else is
-- an error (the rule is then not decided: 503), never "not in any range".
local function peer_of(txn)
  local p = txn:get_var("txn.pr")
  if type(p) ~= "string" then error("ulvo: no peer") end
  p = p:upper()
  if #p == 32 and p:sub(1, 24) == "00000000000000000000FFFF" then p = p:sub(25) end
  if #p ~= 8 and #p ~= 32 or p:find("%X") then error("ulvo: peer is no address") end
  return p
end

local hdrs = memo(function(rec)
  local t = { set = {}, add = {}, rem = {} }
  local items = rec:match("^[^;]*;(.*)$")
  if not items then error("ulvo: bad header record") end
  if items ~= "" then
    for _, it in ipairs(split(items, ",")) do
      local kind, rest = it:sub(1, 1), it:sub(2)
      local name, value = rest:match("^([^=]*)=?(.*)$")
      name, value = unpct(name), unpct(value)
      if kind == "s" then t.set[#t.set + 1] = { name, value }
      elseif kind == "a" then t.add[#t.add + 1] = { name, value }
      elseif kind == "r" then t.rem[#t.rem + 1] = name
      else error("ulvo: bad header item") end
    end
  end
  return t, 2 * #rec + UNIT * (#t.set + #t.add + #t.rem + 1)
end)

local answers = memo(function(rec)
  local f = split(rec, ";")
  if #f ~= 7 or not tonumber(f[1]) then error("ulvo: bad answer record") end
  return { status = tonumber(f[1]), keep = f[2] == "1", plen = tonumber(f[3]) or 0, phrase = unpct(f[4]),
           loc = unpct(f[5]), origin = unpct(f[6]), path = unpct(f[7]) }, 2 * #rec + UNIT
end)

core.register_action("ulvo_gate", { "http-req" }, function(txn)
  local a = addrs(txn:get_var("txn.ac"))
  local peer = peer_of(txn)
  local ok = true
  if anyrange(a.deny, peer) then
    ok = false
  elseif #a.allow > 0 and not anyrange(a.allow, peer) then
    ok = false
  end
  if ok then
    txn:set_var("txn.ok", 1) -- the last statement: see the note above
    return
  end
  txn:set_var("txn.n", "address")
  local r = txn:reply()
  r:set_status(403, "Forbidden")
  r:add_header("Content-Type", "text/plain")
  r:set_body("403 Forbidden")
  txn:done(r)
end)

core.register_action("ulvo_answer", { "http-req" }, function(txn)
  local a = answers(txn:get_var("txn.an"))
  local r = txn:reply()
  r:set_status(a.status, a.phrase ~= "" and a.phrase or nil)
  local ctype = "text/plain"
  local body = ""
  local rule_named = {}
  if a.loc == "" then
    body = a.status .. " " .. a.phrase
  else
    local loc = a.loc
    if a.keep then
      local ck = txn:get_var("txn.ck") or "/"
      local rest = ck:sub(a.plen + 1)
      loc = a.origin .. a.path
      if rest ~= "" then loc = a.origin .. (a.path:gsub("/$", "")) .. rest end
      local q = txn.f:query()
      if q and q ~= "" then loc = loc .. "?" .. q end
    end
    r:add_header("Location", loc)
  end
  local rec = txn:get_var("txn.hd")
  local extra = {}
  if rec then
    local h = hdrs(rec)
    local named = {}
    -- One Location (round 15f-1, S4): a redirect's own wins over a rule's header
    -- of that name, which two Locations would leave to the browser.
    local function mine(kv) return a.loc == "" or kv[1]:lower() ~= "location" end
    for _, kv in ipairs(h.set) do named[kv[1]:lower()] = true; if mine(kv) then extra[#extra + 1] = kv end end
    for _, kv in ipairs(h.add) do if mine(kv) then extra[#extra + 1] = kv end end
    for _, n in ipairs(h.rem) do named[n:lower()] = true end
    for _, kv in ipairs(h.add) do named[kv[1]:lower()] = true end
    if named["content-type"] then ctype = nil end
    rule_named = named
  end
  if ctype and body ~= "" then r:add_header("Content-Type", ctype) end
  for _, kv in ipairs(extra) do r:add_header(kv[1], kv[2]) end
  -- The host's default security headers go on the rule's own answer as on any
  -- answer of the route (http-response rules do not run for a reply made here),
  -- except the names the rule named; HSTS only over TLS on a host that has it.
  local mode = txn:get_var("txn.sh") or ""
  if mode == "d" or mode == "s" then
    local function dflt(name, value)
      if not rule_named[name:lower()] then r:add_header(name, value) end
    end
    local hsts = (txn:get_var("txn.hf") or ""):find("h", 1, true) and txn.f:ssl_fc()
    if hsts then dflt("Strict-Transport-Security", mode == "s" and "max-age=31536000; includeSubDomains" or "max-age=31536000") end
    dflt("X-Content-Type-Options", "nosniff")
    dflt("Referrer-Policy", "strict-origin-when-cross-origin")
    dflt("X-Frame-Options", mode == "s" and "DENY" or "SAMEORIGIN")
    if mode == "s" then
      dflt("Cross-Origin-Opener-Policy", "same-origin")
      dflt("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    end
  end
  r:set_body(body)
  txn:set_var("txn.n", "rule")
  txn:done(r)
end)

core.register_action("ulvo_headers", { "http-res" }, function(txn)
  local h = hdrs(txn:get_var("txn.hd"))
  for _, n in ipairs(h.rem) do txn.http:res_del_header(n) end
  for _, kv in ipairs(h.set) do txn.http:res_set_header(kv[1], kv[2]) end
  for _, kv in ipairs(h.add) do txn.http:res_add_header(kv[1], kv[2]) end
  txn:set_var("txn.hok", 1) -- the last statement: see the note above
end)
`
