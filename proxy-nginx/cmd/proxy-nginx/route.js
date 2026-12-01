// The routing code of the nginx plugin. The table lives in shared dictionaries
// (routes, hosts, certs, cnt, inflight) that the adapter fills over the control
// socket; nothing here reads a file. Apache License 2.0.
//
// hosts:  host or "*.domain" -> {"t":1|0,"r":redirect,"h":hsts,"c":cert id,"g":guarded,"x":has exact routes,
//         "d":the most segments of any route this host can serve (its own and the ones of every host)}
//         " daemon" -> daemon backend, " attempts" -> dial attempts, " gen" -> set when a table is loaded
// routes: host + " " + path (no trailing slash; "" is the root; host "" is every host)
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

// n = 0 means "no limit" for the body (the last tier, 0) and "the daemon decides" for the timeout (the longest)
function tierOf(list, n, none) {
  if (!(n > 0)) { return none; }
  for (var i = 0; i < list.length; i++) { if (n <= list[i]) { return i; } }
  return list.length - 1;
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

// The names of the default security headers the maps of the configuration
// fill; bit i of a route's "nd" is set when the rule named the i-th.
var DEFAULTS = ['x-content-type-options', 'x-frame-options', 'referrer-policy', 'cross-origin-opener-policy', 'permissions-policy'];

function run(r, v) {
  var raw = r.rawHeadersIn;
  if (raw.length > 100) { return '431'; }
  for (var i = 0; i < raw.length; i++) {
    if (raw[i][0].toLowerCase().indexOf('podos-') === 0) { return '400'; }
  }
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
  var host = hostKey(v.host);
  var https = v.scheme === 'https';
  if (https && hostKey(String(v.ssl_server_name || '')) !== host) { return '421'; }
  var h = host === null ? null : hostRec(host);
  if (!h) { return '404'; }
  var key = cp.length > 1 && cp[cp.length - 1] === '/' ? cp.slice(0, -1) : cp;
  if (key === '/') { key = ''; }
  var f = findRoute(h, key, https);
  if (!https && h.rec.r && !(f && (f.rt.po || f.rt.ap))) { return '308'; }
  // A guarded host also refuses a path deeper than any route can be (a route's
  // path has at most MAX_SEGMENTS segments): nothing legitimate asks for one,
  // and the answer there is closed rather than a walk. An unguarded host
  // routes it by the bounded walk, which gives the route the unbounded walk
  // would.
  if (h.rec.g && (deeperThan(rp, MAX_SEGMENTS) || ambiguous(rp))) { return '400'; }
  if (f) { v.rid = f.rt.id; }   // before any answer of the route, so that its request line has an id
  if (!f) { return '404'; }
  var rt = f.rt;
  if (rt.al || rt.dn) {
    if (!allowed(rt, parseAddr(r.remoteAddress))) { v.why = 'address'; return '403'; }
  }
  var cl = r.headersIn['Content-Length'];
  if (cl !== undefined && rt.m > 0 && Number(cl) > rt.m) { return '413'; }
  if (rt.rh || rt.nd) {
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
  if (n === 0) { return '503'; }
  var att = Number(ngx.shared.hosts.get(' attempts')) || 3;
  var start = n > 1 ? ngx.shared.cnt.incr(f.k, 1, 0) % n : 0;
  var out = [];
  for (var j = 0; j < n && j < att; j++) { out.push(list[(start + j) % n]); }
  v.bks = out.join(',');
  v.dkey = rt.d || '';
  if (typeof rt.w === 'string') { v.up_uri = bytesOut(upstream(f.p, rt.w, cp, rq)); }
  // An upgraded connection is idle by nature: the response's headers are
  // already sent, so the route's response timeout would cut a quiet WebSocket.
  var ti = r.headersIn['Upgrade'] ? TIME.length - 1 : tierOf(TIME, rt.t, TIME.length - 1);
  v.tier = tierOf(BODY, rt.m, BODY.length) + '_' + ti;
  return 'proxy';
}

// decide runs once per request (at the server level) and writes its answer
// into the js_var variables; later runs (after an error_page) do nothing.
function decide(r) {
  var v = r.variables;
  if (v.act) { return ''; }
  v.act = run(r, v);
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
function hdr(r) {
  var k = r.variables.rk;
  if (!k) { return; }
  var s = ngx.shared.routes.get(k);
  if (!s) { return; }
  var rt = JSON.parse(s);
  if (rt.rh) { applyHeaders(r, rt.rh, true); }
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
  r.return(st, st + ' ' + (PHRASES[st] || 'Error') + '\n');
}

function inc(r) {
  var v = r.variables;
  if (v.rid && !v.infl) {
    // 0 -> 1: tell the adapter (it reads nginx's stderr) so that it looks at the counters; it does not poll at rest
    if (ngx.shared.inflight.incr(v.rid, 1, 0) === 1) { ngx.log(ngx.WARN, 'podos-busy'); }
    v.infl = '1';
  }
  return '';
}
function dec(r) {
  var v = r.variables;
  if (v.infl) {
    v.infl = '';
    if (ngx.shared.inflight.has(v.rid)) { ngx.shared.inflight.incr(v.rid, -1, 0); }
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

var ZONES = { routes: 1, hosts: 1, certs: 1 };

// POST /set {"z":zone,"set":{k:v},"del":[k]} on the control socket
function ctl(r) {
  try {
    var b = JSON.parse(r.requestText);
    if (!ZONES[b.z]) { r.return(400, 'zone\n'); return; }
    var Z = ngx.shared[b.z];
    var s = b.set || {};
    for (var k in s) { Z.set(k, String(s[k])); }
    var d = b.del || [];
    for (var i = 0; i < d.length; i++) {
      if (b.z === 'routes') {
        var old = Z.get(d[i]);
        if (old) { try { ngx.shared.inflight.delete(JSON.parse(old).id); } catch (e) {} }
        ngx.shared.cnt.delete(d[i]);
      }
      Z.delete(d[i]);
    }
    r.return(200, 'ok\n');
  } catch (e) {
    r.return(507, String(e) + '\n');
  }
}

// GET /zones on the control socket: the use of each dictionary (items, bytes
// of capacity and of free space), for the tests that size the zones.
function zones(r) {
  var o = {};
  for (var z in ZONES) {
    var D = ngx.shared[z];
    o[z] = { items: D.size(), capacity: D.capacity, free: D.freeSpace() };
  }
  r.return(200, JSON.stringify(o));
}

function inflight(r) {
  var z = ngx.shared.inflight, o = {}, ks = z.keys(100000);
  for (var i = 0; i < ks.length; i++) { o[ks[i]] = z.get(ks[i]); }
  r.return(200, JSON.stringify(o));
}

export default {
  decide, p0, p1, p2, p3, p4, inc, dec, cert, key, ctl, inflight, zones, hdr, answer,
  // pure functions, for the tests of the vectors
  bstr, cleanPath, ambiguous, encodePath, upstream, location, hostKey, parseAddr, inRange, allowed,
  cutSegments, deeperThan, bytesOut
};
