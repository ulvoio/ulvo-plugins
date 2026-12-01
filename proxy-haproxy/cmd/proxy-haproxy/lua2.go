package main

// Round 15f-2: the Lua actions of the password, the request headers and the
// answer (cookie flags and the cache rule). They are appended to the script of
// lua.go (one chunk: memo, split, unpct and UNIT are shared).
//
// Every action here
//   - runs inside pcall (guarded): an error is counted and logged as the fixed
//     marker "podos-lua-fail STEP", never the error's text (S13: the text of an
//     error may hold a credential);
//   - sets its explicit pass variable (txn.auth_ok, txn.rq_ok, txn.ck_ok) only
//     as its LAST statement; the configuration answers 503 (request side) or
//     removes every Set-Cookie and sets Cache-Control: no-store (response side)
//     for a route that has the field and no pass variable;
//   - never calls txn:done (it unwinds like an error under pcall): the
//     refusals are plain `http-request return` rules of the configuration.
//
// podos_auth only classifies: txn.auth_ok (right), txn.auth_bad (a counted
// failure) or txn.auth_none (no Basic credentials, not counted). The user's
// hash was looked up by the configuration with the map converter (H8), the
// key record too; the HMAC is txn.c:hmac (H5: 2.5 microseconds). The decoded
// "user:password" is the very input of the HMAC.
const podosLuaSrc2 = `
local stats = { fail = 0, ckrm = 0, ckfail = 0 }

core.register_cli({ "podos", "stats" }, "podos stats : counters of the script", function(applet)
  applet:send(string.format("fail=%d cookie_lines_removed=%d cookie_filter_failed=%d\n", stats.fail, stats.ckrm, stats.ckfail))
end)

-- The requests a stick table could not take an entry for (every entry held by
-- a live stream): the configuration calls podos_zone with the table's short
-- name in the branch of such a request; the status reads the counts.
local zones = { authfail = 0, authfail48 = 0, rate = 0, busy = 0 }

core.register_cli({ "podos", "zones" }, "podos zones : requests a table had no entry for", function(applet)
  applet:send(string.format("authfail=%d authfail48=%d rate=%d busy=%d\n", zones.authfail, zones.authfail48, zones.rate, zones.busy))
end)

core.register_action("podos_zone", { "http-req" }, function(txn, name)
  if zones[name] then zones[name] = zones[name] + 1 end
end, 1)

local function guarded(step, f)
  return function(txn)
    if not pcall(function(t)
    @TESTHOOK@
    return f(t)
  end, txn) then
      stats.fail = stats.fail + 1
      if step == "resp" then stats.ckfail = stats.ckfail + 1 end
      core.Alert("podos-lua-fail " .. step)
    end
  end
end

local function trim(s)
  return (s:gsub("^[ \t]+", ""):gsub("[ \t]+$", ""))
end

local ZERO = string.rep("0", 64)

-- basic returns "none", "bad" or "ok" and the decoded user:password.
local function basic(txn, h)
  local scheme, rest = h:match("^[ \t]*([^ \t]*)(.*)$")
  if scheme:lower() ~= "basic" then return "none" end
  local b, tok, tail = rest:match("^([ \t]*)([^ \t]*)(.*)$")
  if b == "" or tail:find("[^ \t]") then return "bad" end
  local n = #tok
  if n == 0 or n > 684 or n % 4 ~= 0 or not tok:find("^[A-Za-z0-9+/]+=?=?$") then return "bad" end
  local dec = txn.c:b64dec(tok)
  if type(dec) ~= "string" or #dec == 0 or #dec > 512 then return "bad" end
  local c = dec:find(":", 1, true)
  if not c or c > 33 or not dec:sub(1, c - 1):find("^[A-Za-z0-9._-]+$") then return "bad" end
  return "ok", dec
end

core.register_action("podos_auth", { "http-req" }, guarded("auth", function(txn)
  local rec = txn:get_var("txn.qa")
  if type(rec) ~= "string" then error("podos: no record") end
  local key = rec:match("^([^;]+);")
  if not key then error("podos: bad record") end
  local vals = txn.http:req_get_headers()["authorization"]
  local h
  if vals then
    local t = {}
    for i = 0, #vals do t[#t + 1] = vals[i] end
    h = table.concat(t, ", ") -- as nginx joins repeated lines
  end
  if not h then
    txn:set_var("txn.auth_none", 1)
    return
  end
  local kind, dec = basic(txn, h)
  if kind == "none" then
    txn:set_var("txn.auth_none", 1)
    return
  end
  if kind == "bad" then
    txn:set_var("txn.auth_bad", 1)
    return
  end
  local want = txn:get_var("txn.qah")
  local found = (type(want) == "string" and #want == 64) and 1 or 0
  if found == 0 then want = ZERO end -- an unknown user costs the same work
  local got = txn.c:hex(txn.c:hmac(dec, "sha256", key)):lower()
  if #got ~= 64 then error("podos: bad mac") end
  local diff = 0
  for i = 1, 64 do diff = diff | (got:byte(i) ~ want:byte(i)) end
  if diff == 0 and found == 1 then
    txn:set_var("txn.auth_ok", 1) -- the last statement
  else
    txn:set_var("txn.auth_bad", 1)
  end
end))

-- request headers: "sN=VALUE" sets slot N, "rN" removes it; the configuration
-- has one fixed set-header and del-header line per slot.
local rqs = memo(function(rec)
  local t = {}
  if rec ~= "" then
    for _, it in ipairs(split(rec, ",")) do
      local kind, idx, val = it:match("^([sr])(%d+)=?(.*)$")
      if not kind then error("podos: bad request header item") end
      t[#t + 1] = { kind, idx, unpct(val) }
    end
  end
  return t, 2 * #rec + UNIT * (#t + 1)
end)

core.register_action("podos_rq", { "http-req" }, guarded("rq", function(txn)
  local rec = txn:get_var("txn.qrq")
  if type(rec) ~= "string" then error("podos: no record") end
  for _, it in ipairs(rqs(rec)) do
    if it[1] == "s" then
      txn:set_var("txn.rq" .. it[2], it[3])
    else
      txn:set_var("txn.rd" .. it[2], 1)
    end
  end
  txn:set_var("txn.rq_ok", 1) -- the last statement
end))

-- cookie flags: pathrule.CookieFlags
local function cookieflags(line, f)
  if line:find("[\0-\8\10-\31\127]") then return nil end
  local semi = line:find(";", 1, true)
  local first = semi and line:sub(1, semi - 1) or line
  if not first:find("=", 1, true) then return nil end
  local secure, httponly, samesite = false, false, false
  if semi then
    for part in (line:sub(semi + 1) .. ";"):gmatch("(.-);") do
      local name = trim(part:match("^([^=]*)")):lower()
      if name == "secure" then secure = true
      elseif name == "httponly" then httponly = true
      elseif name == "samesite" then samesite = true end
    end
  end
  local out = line
  if f.secure and not secure then out = out .. "; Secure" end
  if f.http_only and not httponly then out = out .. "; HttpOnly" end
  if not samesite then
    if f.same_site == "lax" then out = out .. "; SameSite=Lax"
    elseif f.same_site == "strict" then out = out .. "; SameSite=Strict"
    elseif f.same_site == "none" then out = out .. "; SameSite=None" end
  end
  return out
end

-- the cache rule of a password route: pathrule.CacheControlPrivate
local function splitdirs(v)
  local out, start, quoted, i, n = {}, 1, false, 1, #v
  while i <= n do
    local c = v:sub(i, i)
    if c == "\\" then
      if quoted then i = i + 1 end
    elseif c == '"' then
      quoted = not quoted
    elseif c == "," and not quoted then
      out[#out + 1] = v:sub(start, i - 1)
      start = i + 1
    end
    i = i + 1
  end
  out[#out + 1] = v:sub(start)
  return out
end

local function cacheprivate(v)
  local keep, private = {}, false
  for _, d in ipairs(splitdirs(v)) do
    d = trim(d)
    if d ~= "" then
      local l = trim(d:match("^([^=]*)")):lower()
      if l ~= "public" and l ~= "s-maxage" then
        if (l == "private" or l == "no-store") and l == d:lower() then private = true end
        keep[#keep + 1] = d
      end
    end
  end
  if not private then keep[#keep + 1] = "private" end
  return table.concat(keep, ", ")
end

local ckrec = memo(function(rec)
  local s, h, ss = rec:match("^([01]);([01]);(%a*)$")
  if not s then error("podos: bad cookie record") end
  return { secure = s == "1", http_only = h == "1", same_site = ss }, 2 * #rec + UNIT
end)

local function joined(t)
  local o = {}
  for i = 0, #t do o[#o + 1] = t[i] end
  return table.concat(o, ", ")
end

core.register_action("podos_resp", { "http-res" }, guarded("resp", function(txn)
  local hdrs = txn.http:res_get_headers()
  local rec = txn:get_var("txn.qcr")
  if type(rec) == "string" then
    local f = ckrec(rec)
    local lines = hdrs["set-cookie"]
    if lines then
      local out, removed = {}, 0
      for i = 0, #lines do
        local o = cookieflags(lines[i], f)
        if o then out[#out + 1] = o else removed = removed + 1 end
      end
      txn.http:res_del_header("set-cookie")
      for _, o in ipairs(out) do txn.http:res_add_header("Set-Cookie", o) end
      stats.ckrm = stats.ckrm + removed
    end
  end
  if txn:get_var("txn.qau") then
    local cc = hdrs["cache-control"]
    txn.http:res_set_header("Cache-Control", cc and cacheprivate(joined(cc)) or "private")
  end
  txn:set_var("txn.ck_ok", 1) -- the last statement
end))
`
