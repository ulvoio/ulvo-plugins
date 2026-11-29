// The routing code of the nginx plugin. The table lives in shared dictionaries
// (routes, hosts, certs, cnt, inflight) that the adapter fills over the control
// socket; nothing here reads a file. Apache License 2.0.
//
// hosts:  host or "*.domain" -> {"t":1|0,"r":redirect,"h":hsts,"c":cert id}
//         " daemon" -> daemon backend, " attempts" -> dial attempts, " gen" -> set when a table is loaded
// routes: host + " " + path (no trailing slash; "" is the root; host "" is every host)
//         -> {"id","b":[addr],"d":daemon key,"m":max body,"t":response timeout,"po":plain only,"ap":allow plain,"sh":mode}

var BODY = [1048576, 33554432, 1073741824, 17179869184];   // tiers of client_max_body_size; index 4 = none
var TIME = [5, 15, 60, 300, 3600];                           // tiers of proxy_read_timeout, in seconds

// n = 0 means "no limit" for the body (the last tier, 0) and "the daemon decides" for the timeout (the longest)
function tierOf(list, n, none) {
  if (!(n > 0)) { return none; }
  for (var i = 0; i < list.length; i++) { if (n <= list[i]) { return i; } }
  return list.length - 1;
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

// the longest path prefix of the host, then of every host, that may be served on this scheme
function findRoute(key, path, https) {
  var R = ngx.shared.routes;
  var p = path.length > 1 && path[path.length - 1] === '/' ? path.slice(0, -1) : path;
  if (p === '/') { p = ''; }
  for (;;) {
    var cs = [key + ' ' + p, ' ' + p];
    for (var c = 0; c < 2; c++) {
      var s = R.get(cs[c]);
      if (s) {
        var rt = JSON.parse(s);
        if (!(https && rt.po)) { return { rt: rt, k: cs[c] }; }
      }
    }
    if (p === '') { return null; }
    p = p.slice(0, p.lastIndexOf('/'));
  }
}

function run(r, v) {
  var raw = r.rawHeadersIn;
  if (raw.length > 100) { return '431'; }
  for (var i = 0; i < raw.length; i++) {
    if (raw[i][0].toLowerCase().indexOf('podos-') === 0) { return '400'; }
  }
  if (!ngx.shared.hosts.get(' gen')) { return '503'; }
  var host = v.host.toLowerCase();
  var https = v.scheme === 'https';
  if (https && String(v.ssl_server_name || '').toLowerCase() !== host) { return '421'; }
  var h = hostRec(host);
  if (!h) { return '404'; }
  var q = v.uri;
  var f = findRoute(h.key, q, https);
  if (f) { v.rid = f.rt.id; }   // before any answer of the route, so that its request line has an id
  if (!https && h.rec.r && !(f && (f.rt.po || f.rt.ap))) { return '308'; }
  if (!f) { return '404'; }
  var rt = f.rt;
  var cl = r.headersIn['Content-Length'];
  if (cl !== undefined && rt.m > 0 && Number(cl) > rt.m) { return '413'; }
  var list = rt.b || [];
  if (rt.d) {
    var d = ngx.shared.hosts.get(' daemon');
    if (!d) { return '503'; }
    list = [d];
  }
  var n = list.length;
  if (n === 0) { return '503'; }
  var att = Number(ngx.shared.hosts.get(' attempts')) || 3;
  var start = n > 1 ? ngx.shared.cnt.incr(f.k, 1, 0) % n : 0;
  var out = [];
  for (var j = 0; j < n && j < att; j++) { out.push(list[(start + j) % n]); }
  v.bks = out.join(',');
  v.dkey = rt.d || '';
  var mode = rt.sh === 'strict' ? 's' : (rt.sh === 'off' ? 'o' : 'd');
  v.shm = mode;
  v.hsts = (https && h.rec.h && mode !== 'o') ? '1' : '0';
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

function inflight(r) {
  var z = ngx.shared.inflight, o = {}, ks = z.keys(100000);
  for (var i = 0; i < ks.length; i++) { o[ks[i]] = z.get(ks[i]); }
  r.return(200, JSON.stringify(o));
}

export default { decide, p0, p1, p2, p3, p4, inc, dec, cert, key, ctl, inflight };
