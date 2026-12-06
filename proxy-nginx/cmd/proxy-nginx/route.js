// The routing code of the nginx plugin. The table lives in shared dictionaries
// (routes, hosts, certs, cnt, inflight) that the adapter fills over the control
// socket; nothing here reads a file. Apache License 2.0.
//
// hosts:  host or "*.domain" -> {"t":1|0,"r":redirect,"h":hsts,"c":cert id,"g":guarded,"x":has exact routes,
//         "d":the most segments of any route this host can serve (its own and the ones of every host)}
//         " daemon" -> daemon backend, " attempts" -> dial attempts, " gen" -> set when a table is loaded
// routes: host + " " + path (no trailing slash; "" is the root; host "" is every host)
//         host + " !" -> the guarding routes of a host with "gd": [[path, folded path or "", 1 if exact],..]
//         host + " =" + path for an exact route (read only for a host with "x")
//         -> {"id","b":[addr],"d":daemon key,"m":max body,"t":response timeout,"po":plain only,"ap":allow plain,"sh":mode,
//             "w":rewrite,"an":{"s":status,"l":location,"k":keep path},"rh":{"set":[[n,v]],"add":[[n,v]],"rm":[n]},
//             "nd":mask of default headers the rule named,"al":[[b0,..,bits]],"dn":[[b0,..,bits]]}
//
// The path functions below are the njs copy of internal/adapter/pathrule (the
// one definition of the cleaned path); a test runs the shared vectors through
// them. They work on "byte strings": one character is one byte (see bstr).

var BODY = [1048576, 33554432, 1073741824, 17179869184];   // tiers of client_max_body_size; index 4 = none
var TIME = [5, 15, 60, 300, 3600];                           // tiers of proxy_read_timeout, in seconds

// n = 0 (not set) is the tier the caller names in none: for the body the last
// one (no limit); for the timeout see timeTier
function tierOf(list, n, none) {
  if (!(n > 0)) { return none; }
  for (var i = 0; i < list.length; i++) { if (n <= list[i]) { return i; } }
  return list.length - 1;
}

var LONG_TIER = TIME.length - 1;   // 3600 s: only for a route with max_requests, and the daemon's own routes
var PLAIN_TIERS = TIME.slice(0, LONG_TIER);   // 5, 15, 60, 300

var MAX_LONG_FLIGHT = 100;   // pathrule.MaxLongInFlight
var DEFAULT_TIER = 2;        // 60 s: a service route sent with no timeout (the core's default)

// timeTier is the index of the proxy_read_timeout tier of a request of route
// rt. The 3600 s tier (the long timeout, pathrule.LongTimeout) is given only
// to a route that has max_requests of 1 to 100 (the adapter refuses a timeout
// over 300 without it), when its timeout is over 300 or when the request is an
// upgrade (an idle WebSocket); and to a route of the daemon with no timeout (0:
// the daemon decides, its streams are idle between lines). Any other route has
// at most the 300 s tier: a timeout between two tiers is rounded up, a missing
// one is 60, and an upgrade is 300 whatever the route's shorter timeout is.
function timeTier(rt, upgrade) {
  var plain = PLAIN_TIERS.length - 1;
  if (rt.mx && !(rt.mx.n > MAX_LONG_FLIGHT) && (upgrade || rt.t > PLAIN_TIERS[plain])) { return LONG_TIER; }
  if (rt.d && !(rt.t > 0)) { return LONG_TIER; }
  if (upgrade) { return plain; }
  return tierOf(PLAIN_TIERS, rt.t, DEFAULT_TIER);
}

// bstr turns bytes (a Buffer) into a string of one character per byte.
function bstr(b) {
  var parts = [];
  for (var i = 0; i < b.length; i += 512) {
    var chunk = [];
    for (var j = i; j < b.length && j < i + 512; j++) { chunk.push(b[j]); }
    parts.push(String.fromCharCode.apply(null, chunk));
  }
  return parts.join('');
}

var ASCII = /^[\x00-\x7f]*$/;
var BYTES = /^[\x00-\xff]*$/;

// requestURI is the request target as a byte string. An ASCII one (nearly all)
// is the variable's own text; any other is read from the raw bytes, because
// the text of a variable is UTF-8 decoded.
function requestURI(r) {
  var s = r.variables.request_uri;
  return ASCII.test(s) ? s : bstr(r.rawVariables.request_uri);
}

// bytesOut turns a byte string back into what is written to a variable or a
// header: a string would be UTF-8 encoded (each byte above 0x7F as two), a
// Buffer is written as it is. Plain ASCII stays a string.
function bytesOut(s) {
  if (ASCII.test(s) || !BYTES.test(s)) { return s; }
  var a = [];
  for (var i = 0; i < s.length; i++) { a.push(s.charCodeAt(i)); }
  return Buffer.from(a);
}

function unhex(c) {
  if (c >= 48 && c <= 57) { return c - 48; }
  if (c >= 97 && c <= 102) { return c - 87; }
  if (c >= 65 && c <= 70) { return c - 55; }
  return -1;
}

// A path of plain bytes (no escape, NUL or byte above 0x7F) with no empty and
// no dot segment is its own cleaned form: one test of the engine's regular
// expression instead of a loop over the bytes. Almost every path is one.
var PLAIN_BYTES = /^[\x21\x22\x24\x26-\x7e]*$/;   // no "%" and no "#"
var DOT_OR_EMPTY = /(?:^|\/)\.\.?(?:\/|$)|\/\//;

// cleanPath: percent escapes decoded once, a bad escape or NUL is invalid, then
// empty and "." segments dropped and ".." applied (above the root is invalid);
// a trailing slash is kept. Returns null for an invalid path.
function cleanPath(raw) {
  var n = raw.length;
  if (n === 0 || raw.charCodeAt(0) !== 47) { return null; }
  if (PLAIN_BYTES.test(raw) && raw.indexOf('%') < 0 && !DOT_OR_EMPTY.test(raw)) { return raw; }
  var dec = [];
  for (var i = 0; i < n; i++) {
    var c = raw.charCodeAt(i);
    if (c === 35) { return null; }   // a raw "#" (pathrule: not ok); "%23" is an ordinary byte
    if (c === 37) {
      if (i + 2 >= n) { return null; }
      var h = unhex(raw.charCodeAt(i + 1)), l = unhex(raw.charCodeAt(i + 2));
      if (h < 0 || l < 0) { return null; }
      c = h * 16 + l;
      i += 2;
    }
    if (c === 0) { return null; }
    dec.push(String.fromCharCode(c));
  }
  var segs = dec.join('').slice(1).split('/');
  var out = [], trailing = false;
  for (var k = 0; k < segs.length; k++) {
    var s = segs[k], last = k === segs.length - 1;
    if (s === '' || s === '.') {
      trailing = last;
    } else if (s === '..') {
      if (out.length === 0) { return null; }
      out.pop();
      trailing = last;
    } else {
      out.push(s);
      trailing = false;
    }
  }
  if (out.length === 0) { return '/'; }
  return '/' + out.join('/') + (trailing ? '/' : '');
}

// ambiguous: a spelling a backend might read differently from the cleaned path
function ambiguous(raw) {
  var n = raw.length;
  if (n === 0 || raw.charCodeAt(0) !== 47) { return true; }
  for (var i = 0; i < n; i++) {
    var c = raw.charCodeAt(i);
    if (c === 92 || c === 59 || c === 35 || c === 0) { return true; }
    if (c === 37) {
      if (i + 2 >= n) { return true; }
      var h = unhex(raw.charCodeAt(i + 1)), l = unhex(raw.charCodeAt(i + 2));
      if (h < 0 || l < 0) { return true; }
      var d = h * 16 + l;
      if (d === 47 || d === 92 || d === 46 || d === 37 || d === 0 || d === 59) { return true; }
      i += 2;
    }
  }
  var segs = raw.slice(1).split('/');
  for (var k = 0; k < segs.length; k++) {
    var s = segs[k];
    if (s === '.' || s === '..') { return true; }
    if (s === '' && k !== segs.length - 1) { return true; }
  }
  return false;
}

var HEX = '0123456789ABCDEF';

// encodePath: every byte outside A-Z a-z 0-9 - . _ ~ and "/" is %XX; never
// begins with "//"; "/" when empty.
function encodePath(clean) {
  var out = [];
  for (var i = 0; i < clean.length; i++) {
    var c = clean.charCodeAt(i);
    if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45 || c === 46 || c === 95 || c === 126 || c === 47) {
      out.push(clean[i]);
    } else {
      out.push('%' + HEX[(c >> 4) & 15] + HEX[c & 15]);
    }
  }
  var s = out.join('');
  if (s === '' || s[0] !== '/') { s = '/' + s; }
  while (s.indexOf('//') === 0) { s = s.slice(1); }
  return s;
}

function trimPrefix(s, p) { return s.slice(0, p.length) === p ? s.slice(p.length) : s; }
function trimSuffix(s, p) { return p !== '' && s.length >= p.length && s.slice(s.length - p.length) === p ? s.slice(0, s.length - p.length) : s; }

// upstream: the request URI sent for a rewritten route
function upstream(routePath, rewrite, clean, rawQuery) {
  var rest = trimPrefix(clean, routePath);
  var base = rewrite === '' ? routePath : trimSuffix(rewrite, '/');
  var out = encodePath(base + rest);
  return rawQuery !== '' ? out + '?' + rawQuery : out;
}

function splitTarget(to) {
  var schemes = ['https://', 'http://'];
  for (var i = 0; i < schemes.length; i++) {
    if (to.slice(0, schemes[i].length) === schemes[i]) {
      var rest = to.slice(schemes[i].length);
      var q = rest.indexOf('/'), m = rest.indexOf('?');
      var j = q < 0 ? m : (m < 0 ? q : Math.min(q, m));
      if (j < 0) { return [to, '']; }
      return [schemes[i] + rest.slice(0, j), rest.slice(j)];
    }
  }
  return ['', to];
}

// location: the Location header of a redirect (a = {l: target, k: keep path})
function location(a, routePath, clean, rawQuery) {
  if (!a.k) { return a.l; }
  var t = splitTarget(a.l), origin = t[0], p = t[1];
  var rest = trimPrefix(clean, routePath);
  var out = origin + p;
  if (rest !== '') { out = origin + trimSuffix(p, '/') + encodePath(rest); }
  return rawQuery !== '' ? out + '?' + rawQuery : out;
}

// hostKey: lower case, the port and one trailing dot removed; null for a host
// that cannot be one (the request is answered as an unknown host).
function hostKey(hh) {
  var h = hh;
  if (h.charAt(0) === '[') { return null; }
  var i = h.lastIndexOf(':');
  if (i >= 0) {
    var port = h.slice(i + 1), n = 0;
    if (port.length > 5) { return null; }
    for (var j = 0; j < port.length; j++) {
      var d = port.charCodeAt(j);
      if (d < 48 || d > 57) { return null; }
      n = n * 10 + (d - 48);
    }
    if (n > 65535) { return null; }
    h = h.slice(0, i);
  }
  if (h.charAt(h.length - 1) === '.') { h = h.slice(0, -1); }
  if (h === '' || h.length > 253) { return null; }
  var label = 0, o = [];
  for (var k = 0; k < h.length; k++) {
    var c = h.charCodeAt(k);
    if (c === 46) {
      if (label === 0) { return null; }
      label = 0;
      o.push('.');
      continue;
    }
    if (c >= 65 && c <= 90) { c += 32; }
    else if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45 || c === 95)) { return null; }
    label++;
    if (label > 63) { return null; }
    o.push(String.fromCharCode(c));
  }
  return label === 0 ? null : o.join('');
}

// parseAddr: an IPv4 or IPv6 text as 4 or 16 numbers; null when it is neither.
// An IPv4-mapped IPv6 address gives its 4 numbers.
function parseAddr(s) {
  var z = s.indexOf('%');
  if (z >= 0) { s = s.slice(0, z); }
  if (s.indexOf(':') < 0) { return parseV4(s); }
  var dc = s.indexOf('::');
  if (dc >= 0 && s.indexOf('::', dc + 1) >= 0) { return null; }
  var left, right = [];
  if (dc >= 0) {
    left = words6(dc === 0 ? [] : s.slice(0, dc).split(':'), false);
    right = words6(dc + 2 >= s.length ? [] : s.slice(dc + 2).split(':'), true);
  } else {
    left = words6(s.split(':'), true);
  }
  if (!left || !right) { return null; }
  var total = left.length + right.length;
  if (dc < 0 ? total !== 8 : total > 7) { return null; }
  var all = left, b = [];
  for (var m = total; m < 8 && dc >= 0; m++) { all = all.concat([0]); }
  all = all.concat(right);
  for (var q = 0; q < all.length; q++) { b.push(all[q] >> 8, all[q] & 255); }
  var mapped = true;
  for (var u = 0; u < 10; u++) { if (b[u] !== 0) { mapped = false; } }
  if (mapped && b[10] === 255 && b[11] === 255) { return b.slice(12); }
  return b;
}

// words6 turns groups of an IPv6 text into 16-bit words; the last group of the
// whole address (lastOK) may be a dotted IPv4, which is two words. null if bad.
function words6(list, lastOK) {
  var w = [];
  for (var i = 0; i < list.length; i++) {
    var g = list[i];
    if (g.indexOf('.') >= 0) {
      if (!(lastOK && i === list.length - 1)) { return null; }
      var v4 = parseV4(g);
      if (!v4) { return null; }
      w.push(v4[0] * 256 + v4[1], v4[2] * 256 + v4[3]);
      continue;
    }
    if (g.length < 1 || g.length > 4) { return null; }
    var x = 0;
    for (var j = 0; j < g.length; j++) {
      var d = unhex(g.charCodeAt(j));
      if (d < 0) { return null; }
      x = x * 16 + d;
    }
    w.push(x);
  }
  return w;
}

function parseV4(s) {
  var p = s.split('.');
  if (p.length !== 4) { return null; }
  var b = [];
  for (var i = 0; i < 4; i++) {
    if (p[i] === '' || p[i].length > 3) { return null; }
    var n = 0;
    for (var j = 0; j < p[i].length; j++) {
      var d = p[i].charCodeAt(j);
      if (d < 48 || d > 57) { return null; }
      n = n * 10 + (d - 48);
    }
    if (n > 255) { return null; }
    b.push(n);
  }
  return b;
}

// inRange: rg is [b0, ..., bits] (4 or 16 bytes), ip the peer's bytes
function inRange(rg, ip) {
  var n = rg.length - 1;
  if (!ip || n !== ip.length) { return false; }
  var bits = rg[n], full = bits >> 3, i;
  for (i = 0; i < full; i++) { if (rg[i] !== ip[i]) { return false; } }
  var rem = bits & 7;
  if (rem) {
    var m = (255 << (8 - rem)) & 255;
    if ((rg[full] & m) !== (ip[full] & m)) { return false; }
  }
  return true;
}

// allowed: deny wins; with an allow list the peer must be in it
function allowed(rt, ip) {
  var i;
  if (rt.dn) { for (i = 0; i < rt.dn.length; i++) { if (inRange(rt.dn[i], ip)) { return false; } } }
  if (rt.al && rt.al.length > 0) {
    for (i = 0; i < rt.al.length; i++) { if (inRange(rt.al[i], ip)) { return true; } }
    return false;
  }
  return true;
}

var PHRASES = {
  400: 'Bad Request', 402: 'Payment Required', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
  406: 'Not Acceptable', 408: 'Request Timeout', 409: 'Conflict', 410: 'Gone', 411: 'Length Required',
  412: 'Precondition Failed', 413: 'Content Too Large', 414: 'URI Too Long', 415: 'Unsupported Media Type',
  416: 'Range Not Satisfiable', 417: 'Expectation Failed', 418: "I'm a teapot", 421: 'Misdirected Request',
  422: 'Unprocessable Content', 423: 'Locked', 424: 'Failed Dependency', 425: 'Too Early', 426: 'Upgrade Required',
  428: 'Precondition Required', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large',
  451: 'Unavailable For Legal Reasons', 500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway',
  503: 'Service Unavailable', 504: 'Gateway Timeout', 505: 'HTTP Version Not Supported', 507: 'Insufficient Storage'
};
var REDIRECTS = { 301: 'Moved Permanently', 302: 'Found', 307: 'Temporary Redirect', 308: 'Permanent Redirect' };

// pickStart is the index of the first backend to try for the c-th request of a
// route. Without weights it is round robin. With them (bw, the weights of the
// list, not all equal) it is exact over every W requests, W being their sum:
// request c takes slot x = (c * P) mod W, where P is about 0.618 W and has no
// common factor with W (so the slots of one backend are spread, not a run),
// and the backend whose span of weights holds x. No random numbers.
function gcd(a, b) { while (b) { var t = a % b; a = b; b = t; } return a; }
function pickStart(bw, n, c) {
  if (!bw || bw.length !== n) { return c % n; }
  var sum = 0, i;
  for (i = 0; i < n; i++) { sum += bw[i]; }
  var p = Math.round(sum * 0.618);
  while (p > 1 && gcd(p, sum) !== 1) { p++; }
  var x = ((c % sum) * (p % sum)) % sum;
  for (i = 0; i < n; i++) {
    if (x < bw[i]) { return i; }
    x -= bw[i];
  }
  return 0;
}

function hostRec(host) {
  var H = ngx.shared.hosts;
  var s = H.get(host), key = host;
  if (!s) {
    var dot = host.indexOf('.');
    if (dot > 0) { key = '*' + host.slice(dot); s = H.get(key); }
  }
  return s ? { key: key, rec: JSON.parse(s) } : null;
}

// the exact route of the cleaned key (only for a host that has one), then the
// longest path prefix of the host, then of every host, that may be served on
// this scheme. key is the cleaned path without its trailing slash ("" the root).
//
// The walk is bounded by the host's deepest route (h.rec.d, set with the host):
// a path with more segments is cut to that many first, so the work of a request
// does not grow with its path (a path of 15,000 segments cost a second of the
// only worker), and a key longer than a route's path (MAX_ROUTE_PATH) is not
// asked for at all.
var MAX_ROUTE_PATH = 1024;
var MAX_SEGMENTS = MAX_ROUTE_PATH / 2;   // the most a route's path can hold: "/a/a/..."

// cutSegments returns key cut after its first d segments, or key itself when
// it has no more than d.
function cutSegments(key, d) {
  var i = -1;
  for (var k = 0; k <= d; k++) {
    i = key.indexOf('/', i + 1);
    if (i < 0) { return key; }
  }
  return key.slice(0, i);
}

// deeperThan: does s hold more than n slashes?
function deeperThan(s, n) {
  var i = -1;
  for (var k = 0; k <= n; k++) {
    i = s.indexOf('/', i + 1);
    if (i < 0) { return false; }
  }
  return true;
}

// ---- Round 15f-3: a guarded path in another case (PROTOCOL 13.12).
// Only a host whose record has "gd" gets here. The list of its guarding routes
// is under the routes key "<host> !": [[written path, folded path or "" when
// the same, 1 if exact],..], the folds made at load. The fold is a byte loop of
// our own (njs strings hold one character per byte here: toLowerCase would change
// bytes C0-DE, and /i would too): A-Z lower; C4 B0, C4 B1 -> i; C5 BF -> s;
// E2 84 AA -> k; every other byte as it is. internal/adapter/pathrule.Fold is
// the one definition; a test runs the vectors through both.
function foldBytes(s) {
  var n = s.length, i = 0, c, o = '';
  for (; i < n; i++) {
    c = s.charCodeAt(i);
    if ((c >= 65 && c <= 90) || c === 0xC4 || c === 0xC5 || c === 0xE2) { break; }
  }
  if (i === n) { return s; }
  o = s.slice(0, i);
  for (; i < n; i++) {
    c = s.charCodeAt(i);
    if (c >= 65 && c <= 90) { o += String.fromCharCode(c + 32); }
    else if (c === 0xC4 && i + 1 < n && (s.charCodeAt(i + 1) === 0xB0 || s.charCodeAt(i + 1) === 0xB1)) { o += 'i'; i++; }
    else if (c === 0xC5 && i + 1 < n && s.charCodeAt(i + 1) === 0xBF) { o += 's'; i++; }
    else if (c === 0xE2 && i + 2 < n && s.charCodeAt(i + 1) === 0x84 && s.charCodeAt(i + 2) === 0xAA) { o += 'k'; i += 2; }
    else { o += s[i]; }
  }
  return o;
}

// covers: pathrule.Covers (the key has no trailing slash, "" is the root).
function covers(path, exact, key) {
  if (exact) { return key === path; }
  return path === '' || key === path ||
    (key.length > path.length && key.charCodeAt(path.length) === 47 && key.slice(0, path.length) === path);
}

// caseShadowed: pathrule.CaseShadowed. matchedLen is the written length of the
// route that matches as written, -1 for none. The key is folded at most once,
// and only when a guard longer than the match does not cover it as written.
function caseShadowed(h, key, matchedLen) {
  // the host record says it has guards (the caller checks gd): a missing or
  // unparsable list fails closed as shadowed
  var s = ngx.shared.routes.get(h.key + ' !');
  if (!s) { return true; }
  var gs;
  try { gs = JSON.parse(s); } catch (e) { return true; }
  if (!Array.isArray(gs)) { return true; }
  var folded = null;
  for (var i = 0; i < gs.length; i++) {
    var g = gs[i], w = g[0], ex = g[2] === 1;
    if (w.length <= matchedLen || covers(w, ex, key)) { continue; }
    if (folded === null) { folded = foldBytes(key); }
    if (covers(g[1] === '' ? w : g[1], ex, folded)) { return true; }
  }
  return false;
}

function findRoute(h, key, https) {
  var R = ngx.shared.routes;
  var s, rt;
  // a record without "d" (never written by this adapter) is walked in full depth
  var p = cutSegments(key, h.rec.d === undefined ? MAX_SEGMENTS : h.rec.d);
  // an exact route covers its own path only: a cut key is not one
  if (h.rec.x && p === key && key.length <= MAX_ROUTE_PATH) {
    var ek = h.key + ' =' + key;
    s = R.get(ek);
    if (s) {
      rt = JSON.parse(s);
      if (!(https && rt.po)) { return { rt: rt, k: ek, p: key }; }
    }
  }
  for (;;) {
    if (p.length <= MAX_ROUTE_PATH) {
      var cs = [h.key + ' ' + p, ' ' + p];
      for (var c = 0; c < 2; c++) {
        s = R.get(cs[c]);
        if (s) {
          rt = JSON.parse(s);
          if (!(https && rt.po)) { return { rt: rt, k: cs[c], p: p }; }
        }
      }
    }
    if (p === '') { return null; }
    p = p.slice(0, p.lastIndexOf('/'));
  }
}

// ---- Round 15f-2: password, rate, requests in flight, cookie flags, cache rule.
// Everything below is the njs copy of internal/adapter/pathrule (BasicCredentials,
// ClientKeys, Window, CookieFlags, CacheControlPrivate); the shared vectors are
// run through these functions by a test. A failure never opens: see decide, inc,
// hdr. No error text is ever logged: a fixed marker is.
//
// routes record fields: "a" auth id, "q" {i,n,s} rate, "mx" {i,n} in flight,
//   "ck" {s,h,ss} cookie flags, "rq" {s:[[slot,value]],r:[slot]} request headers
// hosts record: "hba" strip a Basic Authorization on every route of the host
// auth zone, by id: {"r":realm,"k":key hex,"u":[[name,hash],..]}

var crypto = require('crypto');

var AUTH_FAILURES = 10, AUTH_FAILURES_48 = 100, AUTH_WINDOW = 60;
var B64 = /^(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?$/;
var USER = /^[A-Za-z0-9._-]{1,32}$/;
var AUTHORIZATION_SLOT = 10;   // pathrule.RequestHeaderNames: the slot of Authorization

// fail writes the fixed marker of a failed step (never the exception's text:
// it could hold a credential) and the adapter counts it.
function fail(step) { ngx.log(ngx.ERR, 'ulvo-js-fail ' + step); }

// The failure hooks exist in a test build only (go build -tags ulvotest): the
// test build replaces the marker comments "H def", "H throw" and "H lose" (in
// the form of a block comment, as below) by the code of a hook; this text, the
// one a product build embeds and runs, has no hook in it. A hook is a key in
// the hosts dictionary that makes a step throw, to prove that every failure
// closes and none of its text is logged.
/*H def*/

function isBlank(c) { return c === 32 || c === 9; }

// authScheme: the scheme token of an Authorization value and the index after it.
function authScheme(h) {
  var i = 0, n = h.length;
  while (i < n && isBlank(h.charCodeAt(i))) { i++; }
  var j = i;
  while (j < n && !isBlank(h.charCodeAt(j))) { j++; }
  return { s: h.slice(i, j), end: j };
}

function isBasic(h) { return authScheme(h).s.toLowerCase() === 'basic'; }

// anyBasic: some element of the (comma-joined) Authorization value is of scheme
// Basic, wherever in the list ("Bearer t, Basic c" has one). The value is then
// removed whole toward the application.
function anyBasic(lines) {
  for (var i = 0; i < lines.length; i++) {
    var els = splitDirectives(lines[i]);
    for (var j = 0; j < els.length; j++) { if (isBasic(els[j])) { return true; } }
  }
  return false;
}

// basicCredentials: {kind:'none'|'bad'|'ok', user, dec (the bytes "user:password")}
// by the strict pattern of pathrule.BasicCredentials.
function basicCredentials(h) {
  var sc = authScheme(h);
  if (sc.s.toLowerCase() !== 'basic') { return { kind: 'none' }; }
  var n = h.length, i = sc.end, j;
  while (i < n && isBlank(h.charCodeAt(i))) { i++; }
  if (i === sc.end) { return { kind: 'bad' }; }
  j = i;
  while (j < n && !isBlank(h.charCodeAt(j))) { j++; }
  for (var k = j; k < n; k++) { if (!isBlank(h.charCodeAt(k))) { return { kind: 'bad' }; } }
  var tok = h.slice(i, j);
  if (tok.length === 0 || tok.length > 684 || tok.length % 4 !== 0 || !B64.test(tok)) { return { kind: 'bad' }; }
  var dec = Buffer.from(tok, 'base64');
  if (dec.length > 512) { return { kind: 'bad' }; }
  var c = -1;
  for (var m = 0; m < dec.length && m <= 32; m++) { if (dec[m] === 58) { c = m; break; } }
  if (c < 1) { return { kind: 'bad' }; }
  var u = '';
  for (var q = 0; q < c; q++) { u += String.fromCharCode(dec[q]); }
  if (!USER.test(u)) { return { kind: 'bad' }; }
  return { kind: 'ok', user: u, dec: dec };
}

// ctEq: 1 when a and b are equal, 0 otherwise; the loop runs n times, a fixed
// number (the longest a name or a hash can be), whatever the lengths and the
// bytes are: a loop over the longer of the two would take longer for an
// unknown user whose name is longer than the stored one (measured: a gap of
// about 2.5 microseconds, the cost of the loop's extra turns in njs).
function ctEq(a, b, n) {
  var d = a.length ^ b.length;
  for (var i = 0; i < n; i++) { d |= (a.charCodeAt(i) | 0) ^ (b.charCodeAt(i) | 0); }
  return d === 0 ? 1 : 0;
}

var NAME_LEN = 32, HASH_LEN = 64;   // pathrule: the longest name and the hash of a record

// verifyBasic: the same work for a right password, a wrong one and an unknown
// user: one HMAC over the decoded bytes, then every user's name and hash are
// compared in full, with loops of fixed length.
function verifyBasic(rec, cr) {
  var got = crypto.createHmac('sha256', Buffer.from(rec.k, 'hex')).update(cr.dec).digest('hex');
  var ok = 0, us = rec.u || [];
  for (var i = 0; i < us.length; i++) {
    ok |= ctEq(us[i][0], cr.user, NAME_LEN) & ctEq(us[i][1], got, HASH_LEN);
  }
  return ok === 1;
}

function hex2(b) { return (b < 16 ? '0' : '') + b.toString(16); }

// clientKeys: pathrule.ClientKeys over the bytes of parseAddr (4 or 16): an
// IPv4 address (a v4-mapped one too) is 8 hex digits and no /48; an IPv6 one
// its /64 as 16 hex digits and its /48 as 12.
function clientKeys(ip, text) {
  if (!ip) { return { k64: 'x' + String(text).slice(0, 64), k48: '' }; }
  var s = '', i;
  if (ip.length === 4) {
    for (i = 0; i < 4; i++) { s += hex2(ip[i]); }
    return { k64: s, k48: '' };
  }
  for (i = 0; i < 8; i++) { s += hex2(ip[i]); }
  return { k64: s, k48: s.slice(0, 12) };
}

function unixNow() { return Math.floor(Date.now() / 1000); }

// windowOf: pathrule.Window
function windowOf(unix, per) {
  var rem = unix % per;
  return { n: (unix - rem) / per, retry: per - rem };
}

function splitDirectives(v) {
  var out = [], start = 0, quoted = false;
  for (var i = 0; i < v.length; i++) {
    var c = v.charCodeAt(i);
    if (c === 92) { if (quoted) { i++; } }
    else if (c === 34) { quoted = !quoted; }
    else if (c === 44 && !quoted) { out.push(v.slice(start, i)); start = i + 1; }
  }
  out.push(v.slice(start));
  return out;
}

function trimBlanks(s) {
  var i = 0, j = s.length;
  while (i < j && isBlank(s.charCodeAt(i))) { i++; }
  while (j > i && isBlank(s.charCodeAt(j - 1))) { j--; }
  return s.slice(i, j);
}

// asciiLower: the letters A-Z only, and U+0130 as Go's unicode.ToLower reads it
// ("i"): the three flag names are plain ASCII.
function asciiLower(s) {
  var o = '';
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c >= 65 && c <= 90) { c += 32; } else if (c === 0x130) { c = 105; }
    o += String.fromCharCode(c);
  }
  return o;
}

// cacheControlPrivate: pathrule.CacheControlPrivate
function cacheControlPrivate(v, present) {
  if (!present) { return 'private'; }
  var keep = [], priv = false, ds = splitDirectives(v);
  for (var i = 0; i < ds.length; i++) {
    var d = trimBlanks(ds[i]);
    if (d === '') { continue; }
    var eq = d.indexOf('=');
    var l = asciiLower(trimBlanks(eq < 0 ? d : d.slice(0, eq)));
    if (l === 'public' || l === 's-maxage') { continue; }
    if ((l === 'private' || l === 'no-store') && l === asciiLower(d)) { priv = true; }
    keep.push(d);
  }
  if (!priv) { keep.push('private'); }
  return keep.join(', ');
}

// cookieFlags: pathrule.CookieFlags; c is {s,h,ss}. Returns the new line, or
// null for a line that cannot be read (it is removed alone).
function cookieFlags(line, c) {
  var i, b;
  for (i = 0; i < line.length; i++) {
    b = line.charCodeAt(i);
    if (b === 0x7f || (b < 0x20 && b !== 9)) { return null; }
  }
  var parts = line.split(';');
  if (parts[0].indexOf('=') < 0) { return null; }
  var secure = false, httpOnly = false, sameSite = false;
  for (i = 1; i < parts.length; i++) {
    var eq = parts[i].indexOf('=');
    var name = asciiLower(trimBlanks(eq < 0 ? parts[i] : parts[i].slice(0, eq)));
    if (name === 'secure') { secure = true; }
    else if (name === 'httponly') { httpOnly = true; }
    else if (name === 'samesite') { sameSite = true; }
  }
  var out = line;
  if (c.s && !secure) { out += '; Secure'; }
  if (c.h && !httpOnly) { out += '; HttpOnly'; }
  if (!sameSite) {
    if (c.ss === 'lax') { out += '; SameSite=Lax'; }
    else if (c.ss === 'strict') { out += '; SameSite=Strict'; }
    else if (c.ss === 'none') { out += '; SameSite=None'; }
  }
  return out;
}

// livePids: the worker pids the adapter wrote (the master's children, read in
// /proc), and this worker's own, which a new worker is before the adapter has
// looked.
function livePids() {
  var s = ngx.shared.hosts.get(' pids'), out = [], own = String(process.pid);
  if (s) { out = s.split(','); }
  if (out.indexOf(own) < 0) { out.push(own); }
  return out;
}

// authStep is the password (steps 8 of the order): '' to go on, or the answer
// ('401', '429') with why, realm and retry set. An exception goes up to decide.
function authStep(r, v, rt, lines, now, keys) {
  /*H throw*/
  var raw = ngx.shared.auth.get(rt.a);
  if (!raw) { return '503'; }   // a record that is not written: closed, never a pass
  var rec = JSON.parse(raw);
  var F = ngx.shared.authfail;
  var w = windowOf(now, AUTH_WINDOW);
  var k64 = rt.a + '|' + keys.k64 + '|' + w.n;
  var k48 = keys.k48 === '' ? '' : rt.a + '|' + keys.k48 + '|' + w.n;
  v.realm = rec.r;
  v.why = 'password';
  // A locked client is refused before any hash is computed, whatever it sends.
  if ((F.get(k64) || 0) >= AUTH_FAILURES || (k48 !== '' && (F.get(k48) || 0) >= AUTH_FAILURES_48)) {
    v.retry = String(w.retry);
    return '429';
  }
  var cr = lines.length === 0 ? { kind: 'none' } : basicCredentials(lines.join(', '));
  if (cr.kind === 'none') { return '401'; }
  if (cr.kind === 'ok' && verifyBasic(rec, cr)) { v.why = ''; return ''; }
  v.why = 'password_wrong';   // a counted failure: the line says so (it is kept in access mode off)
  F.incr(k64, 1, 0);
  if (k48 !== '') { F.incr(k48, 1, 0); }
  noteFull(F, 'authfail');
  return '401';
}

// noteFull remembers that a counter zone, which evicts its oldest entries when
// it has no room, has no free page left: the adapter reads and clears the mark
// at its next status call (GET /full), so that zones_full names a zone that
// was full at any time since the last call, not only at the moment of the
// call. freeSpace is the count of free pages: cheap. Never throws.
function noteFull(D, name) {
  try {
    if (D.freeSpace() < 1) { ngx.shared.hosts.set(' full:' + name, '1'); }
  } catch (e) { /* a mark that cannot be written is not worth a failure */ }
}

// rateStep: the client's count in the window rises by one; over the limit: 429.
function rateStep(v, q, now, keys) {
  /*H throw*/
  var per = q.s === 1 ? 1 : 60;
  var w = windowOf(now, per);
  var R = per === 1 ? ngx.shared.rate_s : ngx.shared.rate_m;
  var n = R.incr(q.i + '|' + keys.k64 + '|' + w.n, 1, 0);
  noteFull(R, 'rate');
  if (n > q.n) { v.why = 'rate'; v.retry = String(w.retry); return '429'; }
  return '';
}

// The names of the default security headers the maps of the configuration
// fill; bit i of a route's "nd" is set when the rule named the i-th.
var DEFAULTS = ['x-content-type-options', 'x-frame-options', 'referrer-policy', 'cross-origin-opener-policy', 'permissions-policy'];

// ---- The edge listener (protocol 0.4, 13.14). The server of the listener is the
// public server's, with $edge set: run() below has the extra steps. The peer is
// the socket's own address ($remote_addr, no realip, no PROXY protocol).
//
// hosts: "<peer>|<host>" -> "1" for an edge host (a "|" is in no host name);
//        " edge_header" -> the visitor header's name (lower case)

// edgeAuthority is the host part of the request as it was sent: the one of an
// absolute request target, else the Host header. A port in it (the host as
// $host has it never shows one) is a 421.
function edgeAuthority(v) {
  var line = v.request, a = line.indexOf(' '), b = line.lastIndexOf(' ');
  var t = a >= 0 && b > a ? line.slice(a + 1, b) : '';
  if (t.charAt(0) === '/') { return String(v.http_host || ''); }
  var s = t.indexOf('://');
  if (s < 0) { return String(v.http_host || ''); }
  t = t.slice(s + 3);
  var e = t.search(/[\/?#]/);
  return e < 0 ? t : t.slice(0, e);
}

var OCTET = /^(0|[1-9][0-9]{0,2})$/;

// visitorAddr: the text of the one bare address in the header `name`, or null
// (the request is a 400): exactly one line, no list, port, bracket, zone, blank,
// prefix length or leading zero in a dotted octet. An IPv4 address mapped into
// IPv6 is its dotted form. IPv6 is written in lower case.
function visitorAddr(r, name) {
  var raw = r.rawHeadersIn, val = null;
  for (var i = 0; i < raw.length; i++) {
    if (raw[i][0].toLowerCase() === name) {
      if (val !== null) { return null; }
      val = raw[i][1];
    }
  }
  if (val === null || !/^[0-9A-Fa-f:.]{2,45}$/.test(val)) { return null; }
  var tail = val.slice(val.lastIndexOf(':') + 1);
  if (tail.indexOf('.') >= 0) {
    var oc = tail.split('.');
    if (oc.length !== 4) { return null; }
    for (var j = 0; j < 4; j++) { if (!OCTET.test(oc[j])) { return null; } }
  } else if (val.indexOf(':') < 0) {
    return null;
  }
  var ip = parseAddr(val);
  if (!ip) { return null; }
  return ip.length === 4 ? ip.join('.') : val.toLowerCase();
}

// accessToken: the value of the one Cf-Access-Jwt-Assertion line (Access's proof,
// handed to the daemon as Ulvo-Access, 13.16), '' when there is none or the line
// is no token (not the characters of a JWT, or over 8192 bytes: the daemon would
// refuse it, the proxy does not pass it on), and null (a 400) for two lines.
function accessToken(r) {
  var raw = r.rawHeadersIn, val = null;
  for (var i = 0; i < raw.length; i++) {
    if (raw[i][0].toLowerCase() === 'cf-access-jwt-assertion') {
      if (val !== null) { return null; }
      val = raw[i][1];
    }
  }
  return val !== null && val.length <= 8192 && /^[A-Za-z0-9._-]+$/.test(val) ? val : '';
}

// peerInside: the socket's peer (an IPv4-mapped address unmapped by parseAddr)
// is in the list of the origin lock (13.15, key " sources", set with the
// table: a changed list is a push, never a reload). No list: nobody is inside.
function peerInside(peer) {
  var s = ngx.shared.hosts.get(' sources');
  var ip = s ? parseAddr(peer) : null;
  if (!ip) { return false; }
  var list = JSON.parse(s);
  for (var i = 0; i < list.length; i++) { if (inRange(list[i], ip)) { return true; } }
  return false;
}

// lockRoute gives the lock's 403 the id of the route the path would take, so
// that its request line is the route's (the target is read, no header). A
// target that cannot be cleaned, or no route: no id, an unrouted request.
function lockRoute(r, v, h) {
  var ru = requestURI(r), qi = ru.indexOf('?');
  var cp = cleanPath(qi < 0 ? ru : ru.slice(0, qi));
  if (cp === null || ru.indexOf('#') >= 0) { return; }
  var key = cp.length > 1 && cp[cp.length - 1] === '/' ? cp.slice(0, -1) : cp;
  var f = findRoute(h, key === '/' ? '' : key, v.scheme === 'https');
  if (f) { v.rid = f.rt.id; }
}

function run(r, v) {
  var edge = v.edge === '1';
  var peer = r.remoteAddress;
  // Rule 1: the peer and the host, before anything else is read.
  if (edge) {
    var eh = hostKey(v.host);
    if (eh === null || edgeAuthority(v).indexOf(':') >= 0 || !ngx.shared.hosts.get(peer + '|' + eh)) { return '421'; }
  }
  // The origin lock (13.15) on the public listeners. The host is looked up
  // first, so that the 421 of a Host that differs from the SNI and the 404 of
  // an unknown host still come before the 403; the socket's peer is judged
  // before any header is read. lockIn: a marked host and a peer inside, whose
  // visitor header is read below.
  var host = hostKey(v.host);
  var h;   // undefined: not looked up yet
  var lockIn = false;
  if (!edge && host !== null && ngx.shared.hosts.get(' gen')) {
    h = hostRec(host);
    var sni = v.scheme !== 'https' || hostKey(String(v.ssl_server_name || '')) === host;
    if (sni && h && h.rec.p) {
      lockIn = peerInside(peer);
      if (!lockIn && h.rec.p === 'l') { v.why = 'origin_lock'; lockRoute(r, v, h); return '403'; }
    }
  }
  var raw = r.rawHeadersIn;
  if (raw.length > 100) { return '431'; }
  var auths = [];   // every Authorization line, as nginx's $http_ joins them
  for (var i = 0; i < raw.length; i++) {
    var hn = raw[i][0].toLowerCase();
    if (hn.indexOf('ulvo-') === 0) { return '400'; }
    if (hn === 'authorization') { auths.push(raw[i][1]); }
  }
  // More than one Authorization line is ambiguous (which one does the
  // application read? a Basic one hidden behind a Bearer one): 400 on every
  // host, before any route, so that it is not counted for the lock.
  if (auths.length > 1) { return '400'; }
  if (!ngx.shared.hosts.get(' gen')) { return '503'; }
  // an invalid path is a 400 on every host; the route is chosen on the cleaned one
  var ru = requestURI(r);
  // A raw "#" is no spelling of a path: no client sends a fragment, and an
  // application that cuts one at the "#" reads another path than the one routed
  // ("/admin#x" would be served by the route of "/" and read as "/admin"). 400
  // on every host, as HAProxy's own parser does.
  if (ru.indexOf('#') >= 0) { return '400'; }
  var qi = ru.indexOf('?');
  var rp = qi < 0 ? ru : ru.slice(0, qi);
  var rq = qi < 0 ? '' : ru.slice(qi + 1);
  var cp = cleanPath(rp);
  if (cp === null) { return '400'; }
  // The edge listener's request is HTTPS (rule 4): no 308, HSTS as on 443; it has
  // no SNI. Its routes are looked up as on port 80, so that a plain_only route is
  // found (and refused) instead of passed over to a shorter one.
  var https = edge || v.scheme === 'https';
  if (!edge && https && hostKey(String(v.ssl_server_name || '')) !== host) { return '421'; }
  if (h === undefined) { h = host === null ? null : hostRec(host); }
  if (!h) { return '404'; }
  var key = cp.length > 1 && cp[cp.length - 1] === '/' ? cp.slice(0, -1) : cp;
  if (key === '/') { key = ''; }
  var f = findRoute(h, key, edge ? false : https);
  // A peer inside the lock (13.15 rule 2): the visitor's address is the client,
  // read before the redirect, the rules and the limits. P2: a route to the
  // daemon and a route of no host (they match every host) keep the peer.
  var cli = peer;
  if (lockIn && f && !f.rt.d && f.k.charAt(0) !== ' ') {
    v.rid = f.rt.id;
    var lh = ngx.shared.hosts.get(' edge_header');
    cli = lh ? visitorAddr(r, lh) : null;
    if (cli === null) { return '400'; }
    v.vip = cli;
  }
  // Port 80: the host's redirect flag sends a request there to HTTPS unless the
  // route is served on port 80 on purpose. A route with a password on a host
  // with TLS never answers its 401 on port 80 (the challenge and the
  // credentials would cross in the clear): 308 whatever the flag says.
  // An edge host (13.14 rule 6) is a TLS host whatever its routes say: a route's
  // allow-plain-http does not serve it on port 80 (po, the challenge, does).
  // The proxy does not trust the table's flag for it: a host with an edge peer
  // (h.rec.e) redirects whatever "r" says, also with a certificate.
  if (!https && (((h.rec.r || h.rec.e) && !(f && (f.rt.po || (f.rt.ap && !h.rec.e))))|| (h.rec.t === 1 && f && f.rt.a))) { return '308'; }
  if (f) { v.rid = f.rt.id; }   // before any answer of the route, so that its request line has an id
  // Rules 2 and 3: only a route of the host with backends (the daemon's, a plain
  // only one and one of every host are 421), then the visitor's address, which is
  // the client from here on (the address rules, the rate, the log, X-Forwarded-For).
  // Round 14d (13.16, feature console): the one daemon route served here is the
  // route of key "server" of an exact edge host (rule 1 has checked the peer and
  // the host); every other daemon route, a plain_only one, a route of no host and
  // a wildcard stay 421. The token is read now, before anything strips it.
  var console_ = false, access = '';
  if (edge && f) {
    console_ = f.rt.d === 'server' && !f.rt.po && f.k.charAt(0) !== ' ' && f.k.charAt(0) !== '*';
    if ((f.rt.d && !console_) || f.rt.po || f.k.charAt(0) === ' ') { return '421'; }
    var hn = ngx.shared.hosts.get(' edge_header');
    cli = hn ? visitorAddr(r, hn) : null;
    if (cli === null) { return '400'; }
    v.vip = cli;
    if (console_) {
      access = accessToken(r);
      if (access === null) { return '400'; }
    }
  }
  // A guarded host also refuses a path deeper than any route can be (a route's
  // path has at most MAX_SEGMENTS segments): nothing legitimate asks for one,
  // and the answer there is closed rather than a walk. An unguarded host
  // routes it by the bounded walk, which gives the route the unbounded walk
  // would. The 400 has the id of the route the cleaned path chose, so that it
  // is counted and logged for it (reason bad_request); a request no route
  // takes (f is null) stays unrouted.
  if (h.rec.g && (deeperThan(rp, MAX_SEGMENTS) || ambiguous(rp))) { return '400'; }
  // A path in another case than a guarding route's (13.12): 400, counted for the
  // route that matched as written, after the other guard 400s and before the
  // address check. A host without "gd" does no work here.
  if (h.rec.g && h.rec.gd && caseShadowed(h, key, f ? f.p.length : -1)) { return '400'; }
  if (!f) { return '404'; }
  var rt = f.rt;
  if (rt.al || rt.dn) {
    if (!allowed(rt, parseAddr(cli))) { v.why = 'address'; return '403'; }
  }
  // Round 15f-2, in the order of PROTOCOL 13.13: the password, then the rate.
  // Only a request that passed the address check reaches them, and only one
  // that passed the password is counted by the rate.
  var keys = null, now = 0, ip = null;
  if (rt.a || rt.q) {
    ip = parseAddr(cli);
    keys = clientKeys(ip, cli);
    now = unixNow();
  }
  if (rt.a) {
    var ar = authStep(r, v, rt, auths, now, keys);
    if (ar !== '') { return ar; }
  }
  if (rt.q) {
    var qr = rateStep(v, rt.q, now, keys);
    if (qr !== '') { return qr; }
  }
  var cl = r.headersIn['Content-Length'];
  if (cl !== undefined && rt.m > 0 && Number(cl) > rt.m) { return '413'; }
  if (rt.rh || rt.nd || rt.ck || rt.a) {
    v.rk = f.k;
    for (var d = 0; d < DEFAULTS.length; d++) { if (rt.nd & (1 << d)) { v['nd' + d] = '1'; } }
  }
  // the host's default security headers also go on the route's own answer
  // (a redirect without HSTS is a downgrade); not on a refusal above
  var mode = rt.sh === 'strict' ? 's' : (rt.sh === 'off' ? 'o' : 'd');
  v.shm = mode;
  v.hsts = (https && h.rec.h && mode !== 'o') ? '1' : '0';
  if (rt.an) {
    v.why = 'rule';
    v.ans = String(rt.an.s);
    v.loc = rt.an.l ? bytesOut(location(rt.an, f.p, cp, rq)) : '';
    return 'rule';
  }
  var list = rt.b || [];
  if (rt.d) {
    var dm = ngx.shared.hosts.get(' daemon');
    if (!dm) { return '503'; }
    list = [dm];
  }
  var n = list.length;
  // Round 11a: a route that may be woken and has no backend is held by the wake
  // hub in the tier location "w<body>_<time>"; every rule above has run.
  var wake = n === 0 && !!rt.wk;
  if (n === 0 && !wake) { return '503'; }
  if (!wake) {
    var att = Number(ngx.shared.hosts.get(' attempts')) || 3;
    var start = n > 1 ? pickStart(rt.bw, n, ngx.shared.cnt.incr(f.k, 1, 0)) : 0;
    var out = [];
    for (var j = 0; j < n && j < att; j++) { out.push(list[(start + j) % n]); }
    v.bks = out.join(',');
  }
  v.dkey = rt.d || '';
  if (console_) {
    v.pdv_via = 'edge';
    v.pdv_access = access;   // '' (no token, or one that is no token): the header is not sent
  }
  // the origin and the limit of the requests in flight: inc takes the slot
  if (rt.mx) { v.mxi = rt.mx.i; v.mxn = String(rt.mx.n); }
  // request headers: one fixed proxy_set_header line per name of the closed list
  // takes its value from $rq_<slot>; a pass name reads the visitor's own
  if (rt.rq) {
    /*H throw*/
    var rs =rt.rq.s || [], rr = rt.rq.r || [], x;
    for (x = 0; x < rs.length; x++) { v['rq_' + rs[x][0]] = rs[x][1]; }
    for (x = 0; x < rr.length; x++) { v['rq_' + rr[x]] = ''; }
  }
  // the Authorization header never goes to the application on a password
  // route, and a Basic one not on any route of a host that has a password
  // (browsers send credentials to paths below the one that asked)
  if (rt.a || (h.rec.hba && anyBasic(auths))) { v['rq_' + AUTHORIZATION_SLOT] = ''; }
  if (typeof rt.w === 'string') { v.up_uri = bytesOut(upstream(f.p, rt.w, cp, rq)); }
  var ti = timeTier(rt, !!r.headersIn['Upgrade']);
  v.tier = (wake ? 'w' : '') + tierOf(BODY, rt.m, BODY.length) + '_' + ti;
  return 'proxy';
}

// decide runs once per request (at the server level) and writes its answer
// into the js_var variables; later runs (after an error_page) do nothing.
function decide(r) {
  var v = r.variables;
  if (v.act) { return ''; }
  try {
    v.act = run(r, v);
  } catch (e) {
    // A failure of the script closes: 503, never a pass, and the marker only.
    fail('decide');
    v.why = '';
    v.act = '503';
  }
  return '';
}

function pick(r, i) { var l = r.variables.bks; return l ? (l.split(',')[i] || '') : ''; }
function p0(r) { return pick(r, 0); }
function p1(r) { return pick(r, 1); }
function p2(r) { return pick(r, 2); }
function p3(r) { return pick(r, 3); }
function p4(r) { return pick(r, 4); }

// applyHeaders: the rule's changes to the headers of the answer. A name is in
// one list only (the check refuses it twice). "add" keeps the application's
// own values of a name (rawHeadersOut has every line) and appends.
function applyHeaders(r, rh, proxied) {
  var H = r.headersOut, i;
  var rm = rh.rm || [], set = rh.set || [], add = rh.add || [];
  for (i = 0; i < rm.length; i++) { delete H[rm[i]]; }
  for (i = 0; i < set.length; i++) { H[set[i][0]] = set[i][1]; }
  for (i = 0; i < add.length; i++) {
    var cur = [], name = add[i][0].toLowerCase();
    if (proxied) {
      var raw = r.rawHeadersOut;
      for (var j = 0; j < raw.length; j++) { if (raw[j][0].toLowerCase() === name) { cur.push(raw[j][1]); } }
    }
    cur.push(add[i][1]);
    H[add[i][0]] = cur;
  }
}

// hdr is the header filter of the locations that proxy: the application's
// answer, then the rule's changes, then the maps of the configuration fill the
// default headers the rule did not name.
//
// Round 15f-2: then the cookie flags, then on a password route the cache rule.
// The step catches its own exception (a filter that throws gives no answer at
// all): every Set-Cookie of the answer is removed and a password route's answer
// gets "no-store"; the marker is fixed.
function hdr(r) {
  var k = r.variables.rk;
  if (!k) { return; }
  var pw = false, ck = true;   // unknown until the record is read: closed
  try {
    var s = ngx.shared.routes.get(k);
    if (!s) { return; }
    var rt = JSON.parse(s);
    pw = !!rt.a;
    ck = !!rt.ck;
    if (pw || ck) { /*H throw*/ }
    if (rt.rh) { applyHeaders(r, rt.rh, true); }
    if (rt.ck) { setCookies(r, rt.ck); }
    if (pw) { cacheRule(r); }
  } catch (e) {
    fail('hdr');
    try {
      if (ck) { delete r.headersOut['Set-Cookie']; }
      if (pw) { r.headersOut['Cache-Control'] = 'no-store'; }
    } catch (e2) { fail('hdr'); }
  }
}

function setCookies(r, flags) {
  var cur = r.headersOut['Set-Cookie'];
  if (cur === undefined) { return; }
  var lines = Array.isArray(cur) ? cur : [cur], out = [], removed = 0;
  for (var i = 0; i < lines.length; i++) {
    var o = cookieFlags(String(lines[i]), flags);
    if (o === null) { removed++; } else { out.push(o); }
  }
  if (out.length > 0) { r.headersOut['Set-Cookie'] = out; } else { delete r.headersOut['Set-Cookie']; }
  if (removed > 0) { ngx.log(ngx.WARN, 'ulvo-cookie-removed ' + removed); }
}

function cacheRule(r) {
  var raw = r.rawHeadersOut, vals = [];
  for (var i = 0; i < raw.length; i++) {
    if (raw[i][0].toLowerCase() === 'cache-control') { vals.push(raw[i][1]); }
  }
  r.headersOut['Cache-Control'] = cacheControlPrivate(vals.join(', '), vals.length > 0);
}

// answer is the route's own status or redirect: it answers only when decide
// chose it (the location is internal as well).
function answer(r) {
  var v = r.variables;
  if (v.act !== 'rule' || !v.ans) { r.return(404, 'not found\n'); return; }
  var st = Number(v.ans);
  if (v.rk) {
    var s = ngx.shared.routes.get(v.rk);
    if (s) {
      var rt = JSON.parse(s);
      if (rt.rh) { applyHeaders(r, rt.rh, false); }
    }
  }
  if (v.loc) {
    // r.return takes the text of a 3xx as the redirect target, so the answer is
    // written out: the Location is the one the matcher built, the body ours.
    var body = st + ' ' + (REDIRECTS[st] || 'Redirect') + '\n';
    r.status = st;
    r.headersOut['Location'] = r.rawVariables.loc;   // the bytes as they were made (v.loc would be UTF-8 again)
    r.headersOut['Content-Type'] = 'text/plain';
    r.headersOut['Content-Length'] = String(body.length);
    r.sendHeader();
    r.send(body);
    r.finish();
    return;
  }
  r.return(st, st + ' ' + (PHRASES[st] || 'Error'));   // no newline: the same fixed text as 401, 429 and busy
}

// The counts of requests in flight are kept per worker: the key is the id, a
// bar and the pid of the worker that took the slot. A worker that dies cannot
// give its slots back, so the adapter (on its 2 s tick) writes the live pids
// (hosts ' pids') and deletes the keys of every other pid (reap): a stuck count
// closes a route for at most that long and never opens it. The sum over the
// live pids is the count of an origin.
//
// inflight: per route, the gauge the adapter reports. busy: per origin of
// max_requests, the limit. Both delete a key that reaches 0.
function inc(r) {
  var v = r.variables;
  try {
    var pid = String(process.pid);
    if (v.mxi && !v.mxk) {
      /*H throw*/
      /*H lose*/
      var B = ngx.shared.busy, ps = livePids(), sum = 0;
      for (var i = 0; i < ps.length; i++) { sum += B.get(v.mxi + '|' + ps[i]) || 0; }
      if (!(sum < Number(v.mxn))) { v.why = 'busy'; v.act = 'busy'; return ''; }   // also when the limit is not a number
      B.incr(v.mxi + '|' + pid, 1, 0);
      v.mxk = v.mxi + '|' + pid;
    }
    if (v.rid && !v.infl) {
      // 0 -> 1: tell the adapter (it reads nginx's stderr) so that it looks at the counters; it does not poll at rest
      var ik = v.rid + '|' + pid;
      if (ngx.shared.inflight.incr(ik, 1, 0) === 1) { ngx.log(ngx.WARN, 'ulvo-busy'); }
      v.infl = ik;
    }
  } catch (e) {
    // the count cannot be taken or tracked (the zone is full, an exception): the
    // answer is the closed one, and the slot taken so far is given back by dec
    fail('inc');
    if (v.mxi) {
      v.why = 'busy'; v.act = 'busy';
      try { ngx.shared.hosts.set(' full:busy', '1'); } catch (e2) { /* as noteFull */ }
    }
  }
  return '';
}

function release(Z, k) {
  if (Z.has(k) && Z.incr(k, -1, 0) <= 0) { Z.delete(k); }
}

function dec(r) {
  var v = r.variables;
  try {
    if (v.mxk) { var k = v.mxk; v.mxk = ''; release(ngx.shared.busy, k); }
    if (v.infl) { var ik = v.infl; v.infl = ''; release(ngx.shared.inflight, ik); }
  } catch (e) {
    fail('dec');
  }
  return '';
}

function certPart(r, ext) {
  var h = hostRec(String(r.variables.ssl_server_name || '').toLowerCase());
  if (!h || h.rec.t !== 1 || !h.rec.c) { return ''; }
  return ngx.shared.certs.get(h.rec.c + ext) || '';
}
function cert(r) { return certPart(r, '.crt'); }
function key(r) { return certPart(r, '.key'); }

var ZONES = { routes: 1, hosts: 1, certs: 1, auth: 1 };   // hosts also holds the test build's hooks
// the zones GET /zones reports (sizes only: never a key or a value)
var REPORTED = ['routes', 'hosts', 'certs', 'auth', 'authfail', 'rate_s', 'rate_m', 'busy', 'inflight'];

// POST /set {"z":zone,"set":{k:v},"del":[k]} on the control socket
function ctl(r) {
  try {
    var b = JSON.parse(r.requestText);
    if (!ZONES[b.z]) { r.return(400, 'zone\n'); return; }
    var Z = ngx.shared[b.z];
    var s = b.set || {};
    for (var k in s) { Z.set(k, String(s[k])); }
    var d = b.del || [];
    var gone = {}, any = false;
    for (var i = 0; i < d.length; i++) {
      if (b.z === 'routes') {
        var old = Z.get(d[i]);
        if (old) { try { gone[JSON.parse(old).id] = 1; any = true; } catch (e) {} }
        ngx.shared.cnt.delete(d[i]);
      }
      Z.delete(d[i]);
    }
    if (any) {
      // a removed route's gauge goes with it (a request still in flight does not bring it back: dec only lowers a key that exists)
      var I = ngx.shared.inflight, ks = I.keys(100000);
      for (var j = 0; j < ks.length; j++) { if (gone[ks[j].slice(0, ks[j].lastIndexOf('|'))]) { I.delete(ks[j]); } }
    }
    r.return(200, 'ok\n');
  } catch (e) {
    // the text of an exception is not returned: the adapter puts it in its error
    r.return(507, 'zone full or script error\n');
  }
}

// POST /reap {"pids":[n,..]} on the control socket: the live worker pids. They
// are written (inc sums over them), and the busy and inflight keys of every
// other pid are deleted. Answers the number of keys deleted.
function reap(r) {
  try {
    var b = JSON.parse(r.requestText), live = {}, i, n = 0;
    for (i = 0; i < b.pids.length; i++) { live[String(b.pids[i])] = 1; }
    ngx.shared.hosts.set(' pids', Object.keys(live).join(','));
    var zs = [ngx.shared.busy, ngx.shared.inflight];
    for (var z = 0; z < zs.length; z++) {
      var ks = zs[z].keys(100000);
      for (i = 0; i < ks.length; i++) {
        if (!live[ks[i].slice(ks[i].lastIndexOf('|') + 1)]) { zs[z].delete(ks[i]); n++; }
      }
    }
    r.return(200, String(n));
  } catch (e) {
    r.return(507, 'script error\n');
  }
}

// GET /zones on the control socket: the use of each dictionary (items, bytes
// of capacity and of free space), for the tests that size the zones and for
// the status.
function zones(r) {
  var o = {};
  for (var i = 0; i < REPORTED.length; i++) {
    var D = ngx.shared[REPORTED[i]];
    o[REPORTED[i]] = { items: D.size(), capacity: D.capacity, free: D.freeSpace() };
  }
  r.return(200, JSON.stringify(o));
}

// GET /full on the control socket: the names of the counter zones that were
// full since the last call (see noteFull), as a comma-separated list; the
// marks are cleared by the read.
function full(r) {
  var out = [], H = ngx.shared.hosts, names = ['authfail', 'rate', 'busy'];
  try {
    for (var i = 0; i < names.length; i++) {
      var k = ' full:' + names[i];
      if (H.get(k) !== undefined) { out.push(names[i]); H.delete(k); }
    }
    r.return(200, out.join(','));
  } catch (e) {
    r.return(507, 'script error\n');
  }
}

// GET /inflight: the requests in flight of each route, summed over the workers.
function inflight(r) {
  var z = ngx.shared.inflight, o = {}, ks = z.keys(100000);
  for (var i = 0; i < ks.length; i++) {
    var id = ks[i].slice(0, ks[i].lastIndexOf('|'));
    o[id] = (o[id] || 0) + (z.get(ks[i]) || 0);
  }
  r.return(200, JSON.stringify(o));
}

export default {
  decide, p0, p1, p2, p3, p4, inc, dec, cert, key, ctl, reap, inflight, zones, full, hdr, answer,
  // pure functions, for the tests of the vectors
  bstr, cleanPath, ambiguous, encodePath, upstream, location, hostKey, parseAddr, inRange, allowed,
  cutSegments, deeperThan, foldBytes, bytesOut, pickStart, timeTier, anyBasic, basicCredentials, verifyBasic, clientKeys, windowOf, cookieFlags, cacheControlPrivate, caseShadowed
};
