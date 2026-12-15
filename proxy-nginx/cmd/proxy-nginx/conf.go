package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Tiers of the two limits nginx cannot take from a variable: the route's
// value is rounded UP to the next tier and the request is sent to the
// location of that tier (route.js has the same lists).
var (
	bodyTiers = []int64{1 << 20, 32 << 20, 1 << 30, 16 << 30, 0} // 0: no limit
	timeTiers = []int{5, 15, 60, 300, 3600}
)

const maxAttempts = 5

// maxWakeSeconds is the most a route waits (the hub clamps to it); the hold's
// read timeout is this plus 3 s whatever a table says, a backstop behind the
// hub's own deadline, so that a longer wake never changes the configuration.
const maxWakeSeconds = 600

// routesZone is the size of nginx's shared dictionary of routes. Measured
// (TestRoutesZoneAtEveryCap, nginx 1.30.8, njs 1.0.2): a table at every cap of
// the core (4 MiB of rule bytes in rules of 8 KiB) takes about 6.5 MB of the
// zone, and a full replacement by a second such table (the push sets the new
// keys before it deletes the old) peaks at about 13 MB. 20 MiB keeps the peak
// at 62% of the zone, a margin of a half; a zone is address space that is
// touched only as far as it is used.
const routesZone = "20m"

// authZone is the size of the dictionary of password records: 256 records of
// at most 2,200 bytes take a 4 KiB page each (1 MiB), and a replaced record is
// written before the old one is freed (design 11, M1). Measured by
// TestAuthZoneAtEveryCap.
const authZone = "2m"

// slotOf is the slot of a request header name (any case) in the closed list of
// the rule's request headers, or -1.
func slotOf(name string) int {
	for i, n := range pathrule.RequestHeaderNames {
		if strings.EqualFold(n.Name, name) {
			return i
		}
	}
	return -1
}

var headerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

// ours are headers the configuration sets itself; a strip line for them would
// collide with the set line.
var ours = map[string]bool{
	"host": true, "x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true,
	"x-request-id": true, "upgrade": true, "connection": true,
	"ulvo-route": true, "ulvo-client": true, "ulvo-scheme": true, "ulvo-request-id": true,
	"ulvo-via": true, "ulvo-access": true,
}

// listenSpec is one handed-over socket as nginx must name it in `listen`.
type listenSpec struct {
	Addr netip.AddrPort
	TLS  bool
	Edge bool // the third listener (protocol 0.4, 13.14): plain HTTP, served by the edge rules
}

type confParams struct {
	Dir, Module string
	Listeners   []listenSpec // http, https and, with the feature edge, edge
	Limits      sdk.ProxyLimits
	Strip       []string
	RoutesZone  string // the size of the routes dictionary; "" is routesZone (a test makes it small)
	AuthZone    string // the size of the auth dictionary; "" is authZone (a test makes it small)
	// StripSlot holds the slots of the closed list of request headers (index in
	// pathrule.RequestHeaderNames) that the table's strip_headers names: they
	// start empty (removed) whatever their default.
	StripSlot map[int]bool
	// Wake is true when a route of the table sleeps (ProxyRoute.Wake): only then
	// the configuration has the hold's locations (round 11a). Each location
	// costs memory in the master and in every worker, so a proxy without a
	// sleeping service does not carry them. The first sleeping service changes
	// the text, which reloads nginx once, as any other change of it does.
	Wake bool
}

// confFor validates the parts of a table that enter the configuration text
// and returns the parameters; every value that is written is checked here.
func confFor(dir, module string, ls []listenSpec, t sdk.ProxyTable) (confParams, error) {
	l := t.Limits
	if l.HeaderBytes < 4096 || l.HeaderBytes > 1<<20 || l.HeaderTimeoutSeconds < 1 || l.IdleTimeoutSeconds < 1 ||
		l.BodyIdleTimeoutSeconds < 1 || l.DialTimeoutSeconds < 1 || l.HTTP2MaxStreams < 1 || l.HTTP2MaxStreams > 1024 {
		return confParams{}, fmt.Errorf("limits are out of range")
	}
	l.DialAttempts = min(max(l.DialAttempts, 1), maxAttempts)
	var strip []string
	slots := map[int]bool{}
	for _, n := range t.StripHeaders {
		n = strings.ToLower(n)
		if !headerName.MatchString(n) {
			return confParams{}, fmt.Errorf("strip_headers: %q is not a header name", n)
		}
		if i := slotOf(n); i >= 0 {
			// a name of the closed list has its own line (a rule may set it)
			slots[i] = true
			continue
		}
		if !ours[n] && !strings.HasPrefix(n, "ulvo-") && !slices.Contains(strip, n) {
			strip = append(strip, n)
		}
	}
	slices.Sort(strip)
	// A wildcard edge socket is told from the others by its port alone: no other
	// socket may share it, or a public request would be read as an edge one.
	for _, e := range ls {
		if !e.Edge || !e.Addr.Addr().IsUnspecified() {
			continue
		}
		for _, o := range ls {
			if !o.Edge && o.Addr.Port() == e.Addr.Port() {
				return confParams{}, fmt.Errorf("the edge listener on a wildcard address shares port %d with another listener", e.Addr.Port())
			}
		}
	}
	wake := false
	for _, rt := range t.Routes {
		wake = wake || rt.Wake
	}
	return confParams{Dir: dir, Module: module, Listeners: ls, Limits: l, Strip: strip, StripSlot: slots, Wake: wake}, nil
}

// edgeKey is the entry of the $edge map: 1 for the edge socket. The key is the
// socket's own address and port (never a header); a wildcard address is told by
// its port alone. Without an edge listener the map has no entry.
func (c confParams) edgeKey() string {
	for _, s := range c.Listeners {
		if !s.Edge {
			continue
		}
		if s.Addr.Addr().IsUnspecified() {
			return fmt.Sprintf(` "~:%d$" 1;`, s.Addr.Port())
		}
		return fmt.Sprintf(` "%s:%d" 1;`, s.Addr.Addr(), s.Addr.Port())
	}
	return ""
}

func (c confParams) listen(s listenSpec, first bool) string {
	a := s.Addr.String()
	tail := ""
	if s.TLS {
		tail += " ssl"
	}
	if first {
		tail += " default_server"
		if s.Addr.Addr().Is6() && s.Addr.Addr().IsUnspecified() {
			tail += " ipv6only=off"
		}
	}
	return "listen " + a + tail + ";"
}

// proxyCommon is repeated in every location that proxies: proxy_set_header and
// add_header at one level replace all inherited ones.
func (c confParams) proxyCommon() string {
	var b strings.Builder
	b.WriteString(`
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $client;
    proxy_set_header X-Forwarded-Proto $fproto;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Request-Id $request_id;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $conn_up;
    proxy_set_header Ulvo-Route $dkey;
    proxy_set_header Ulvo-Client $pd_client;
    proxy_set_header Ulvo-Scheme $pd_scheme;
    proxy_set_header Ulvo-Request-Id $pd_rid;
    proxy_set_header Ulvo-Via $pdv_via;
    proxy_set_header Ulvo-Access $pdv_access;
`)
	// The closed list of request headers a rule may change: one line each, in
	// every location, whatever the rules are (a rule only supplies values).
	for i, n := range pathrule.RequestHeaderNames {
		fmt.Fprintf(&b, "    proxy_set_header %s $rq_%d;\n", n.Name, i)
	}
	for _, n := range c.Strip {
		fmt.Fprintf(&b, "    proxy_set_header %s \"\";\n", n)
	}
	b.WriteString("    proxy_hide_header Server;\n    proxy_hide_header X-Powered-By;\n")
	// The X-Accel-* answer headers are nginx's own protocol between a backend
	// and the proxy. One would turn a backend's answer into a request for an
	// internal location of ours (the proxy's own 403 or tier locations: five or
	// more requests to the backend and a 500 from one header), or throttle and
	// re-label the answer. They are ignored, and none reaches the visitor.
	// X-Accel-Buffering stays honoured (a stream, as server-sent events, asks
	// for it; it opens nothing and loops nowhere) but is not passed on either.
	b.WriteString("    proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Charset;\n")
	for _, n := range []string{"X-Accel-Redirect", "X-Accel-Expires", "X-Accel-Limit-Rate", "X-Accel-Charset", "X-Accel-Buffering"} {
		fmt.Fprintf(&b, "    proxy_hide_header %s;\n", n)
	}
	b.WriteString(ngxDefaultHeaders)
	return b.String()
}

// ngxDefaultHeaders are the host's default security headers (the maps fill them
// only where the answer or the rule did not name them). They stand in the
// locations that proxy and in the one of a rule's own answer.
const ngxDefaultHeaders = `    add_header Strict-Transport-Security $o_hsts always;
    add_header X-Content-Type-Options $o_xcto always;
    add_header X-Frame-Options $o_xfo always;
    add_header Referrer-Policy $o_ref always;
    add_header Cross-Origin-Opener-Policy $o_coop always;
    add_header Permissions-Policy $o_perm always;
`

const errorPages = `    error_page 400 /.ulvo-act/400;
    error_page 413 /.ulvo-act/413;
    error_page 414 /.ulvo-act/414;
    error_page 431 /.ulvo-act/431;
    error_page 500 /.ulvo-act/500;
    error_page 503 /.ulvo-act/503;
`

const errorPagesDial = `    error_page 502 /.ulvo-act/502;
    error_page 504 /.ulvo-act/504;
`

const front = `
    if ($bad_upgrade) { rewrite ^ /.ulvo-act/400 last; }
    set $x $decide;
    if ($act = "") { rewrite ^ /.ulvo-act/503 last; }
    if ($act = proxy) { rewrite ^ /.ulvo-tier/$tier last; }
    rewrite ^ /.ulvo-act/$act last;
`

// actions are the answers that need no backend.
var actions = []struct {
	name string
	code int
	text string
}{
	{"400", 400, "bad request"}, {"404", 404, "unknown host"}, {"413", 413, "request too large"},
	{"421", 421, "misdirected request"}, {"431", 431, "too many headers"}, {"414", 414, "request too long"}, {"500", 500, "internal error"}, {"502", 502, "bad gateway"}, {"504", 504, "gateway timeout"}, {"503", 503, "service unavailable"},
}

// text returns the whole nginx.conf. It is generated from checked values
// only; nothing in it comes from a visitor.
func (c confParams) text() string {
	l := c.Limits
	att := l.DialAttempts
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	// worker_rlimit_core 0: a crash of the worker leaves no core file, which
	// would hold keys, hashes and Authorization headers from its memory.
	w("daemon off;\nworker_processes 1;\nworker_rlimit_core 0;\npid %s/nginx.pid;\nerror_log stderr warn;\nworker_shutdown_timeout 1h;\n", c.Dir)
	w("load_module %s;\nevents { worker_connections 8192; }\nhttp {\n", c.Module)
	// absolute_redirect off: a rule's relative Location ("/new") is sent as written
	// the variables of the closed list of request headers and the counters make
	// more than the default hash can hold well
	w("  variables_hash_max_size 2048;\n  variables_hash_bucket_size 128;\n")
	w("  server_tokens off;\n  absolute_redirect off;\n  default_type text/plain;\n  sendfile off;\n  ignore_invalid_headers on;\n  underscores_in_headers off;\n")
	w("  client_body_temp_path %[1]s/tmp/cb; proxy_temp_path %[1]s/tmp/pt; fastcgi_temp_path %[1]s/tmp/fc; uwsgi_temp_path %[1]s/tmp/uw; scgi_temp_path %[1]s/tmp/sc;\n", c.Dir)
	// One large buffer of header_bytes: a request line or a header line cannot be
	// longer than it, and a head that does not fit the 4k buffer goes on in that one
	// buffer (not a second one). The real bound for the whole head is therefore
	// about header_bytes plus the 4k first buffer; nginx has no exact total limit.
	w("  client_header_buffer_size 4k;\n  large_client_header_buffers 1 %dk;\n", max(l.HeaderBytes/1024, 4))
	w("  client_header_timeout %ds;\n  client_body_timeout %ds;\n  send_timeout %ds;\n  keepalive_timeout %ds;\n  keepalive_requests 1000;\n",
		l.HeaderTimeoutSeconds, l.BodyIdleTimeoutSeconds, l.BodyIdleTimeoutSeconds, l.IdleTimeoutSeconds)
	w("  http2_max_concurrent_streams %d;\n  proxy_connect_timeout %ds;\n  proxy_send_timeout %ds;\n", l.HTTP2MaxStreams, l.DialTimeoutSeconds, l.BodyIdleTimeoutSeconds)
	// 16k for the head of an answer (as HAProxy's buffer): a Set-Cookie line of 5 KiB
	// must reach the cookie flags, not a 502 (trial N4e). proxy_busy_buffers_size
	// must be at least that and under the other buffers (8 of 4k) less one.
	w("  proxy_buffer_size 16k;\n  proxy_busy_buffers_size 16k;\n")
	w("  proxy_http_version 1.1;\n  proxy_request_buffering off;\n  proxy_max_temp_file_size 0;\n  proxy_next_upstream off;\n  proxy_intercept_errors off;\n")
	w("  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n")
	w("  ssl_prefer_server_ciphers off;\n  ssl_session_tickets off;\n  ssl_certificate_cache max=1000 inactive=10m valid=1m;\n")
	w("  js_import d from %s/route.js;\n", c.Dir)
	// routes: a table at every cap holds 4 MiB of rules in records of up to 8 KiB
	// that the slab allocator rounds up, besides 4,096 plain routes; the zone's
	// pages are mapped but cost memory only when they are written.
	zone := c.RoutesZone
	if zone == "" {
		zone = routesZone
	}
	w("  js_shared_dict_zone zone=routes:%s type=string;\n  js_shared_dict_zone zone=hosts:1m type=string;\n  js_shared_dict_zone zone=certs:8m type=string;\n", zone)
	w("  js_shared_dict_zone zone=cnt:1m type=number;\n  js_shared_dict_zone zone=inflight:1m type=number;\n")
	// Round 15f-2. auth: 256 records of at most 2,200 bytes (a page of 4 KiB each
	// in the slab), twice over because njs allocates the new value of a key
	// before it frees the old one. The counters of the lock and the rates evict
	// their oldest entries when full (they are shared by every project: a flood
	// must not refuse the others' visitors) and let an entry go after its window;
	// busy holds the requests in flight of the origins of max_requests, by origin
	// and worker pid, and never expires: when it cannot be written the request
	// is refused (503).
	az := c.AuthZone
	if az == "" {
		az = authZone
	}
	w("  js_shared_dict_zone zone=auth:%s type=string;\n", az)
	w("  js_shared_dict_zone zone=authfail:1m type=number timeout=120s evict;\n")
	w("  js_shared_dict_zone zone=rate_s:1m type=number timeout=2s evict;\n  js_shared_dict_zone zone=rate_m:4m type=number timeout=120s evict;\n")
	w("  js_shared_dict_zone zone=busy:256k type=number;\n")
	w("  js_set $decide d.decide;\n  js_set $inc d.inc;\n  js_set $dec d.dec;\n  js_set $cert d.cert;\n  js_set $key d.key;\n")
	for i := 0; i < att; i++ {
		w("  js_set $b%[1]d d.p%[1]d;\n", i)
	}
	w("  js_var $act;\n  js_var $rid;\n  js_var $dkey;\n  js_var $bks;\n  js_var $shm;\n  js_var $hsts;\n  js_var $tier;\n  js_var $infl;\n")
	// Round 15f-2: the realm and Retry-After of a 401 and a 429, the origin and
	// limit of the requests in flight and the key of the slot a request holds, and
	// one variable for each name of the closed list of request headers: a header
	// that a visitor may send and the application gets as it is (a pass name)
	// reads the visitor's own; a removed one starts empty (nginx drops a header
	// whose value is empty); decide writes the rule's value or "".
	w("  js_var $realm;\n  js_var $retry;\n  js_var $mxi;\n  js_var $mxn;\n  js_var $mxk;\n")
	for i, n := range pathrule.RequestHeaderNames {
		if n.Default == pathrule.DefaultPass && !c.StripSlot[i] {
			w("  js_var $rq_%d $http_%s;\n", i, strings.ReplaceAll(strings.ToLower(n.Name), "-", "_"))
		} else {
			w("  js_var $rq_%d;\n", i)
		}
	}
	// The rule's variables: the request URI to send (the raw one unless the route
	// rewrites), why the proxy itself answered (rule, address), the route's own
	// answer, the route whose response headers change, and the default headers
	// the rule named.
	w("  js_var $up_uri $request_uri;\n  js_var $why;\n  js_var $ans;\n  js_var $loc;\n  js_var $rk;\n")
	for i := range ngxDefaultHeaders {
		w("  js_var $nd%d;\n", i)
	}
	// $vip is the visitor's address, set by route.js on the edge listener only
	// (13.14 rule 3); where it is empty the client is the peer. $edge is 1 in
	// the edge server alone: there the request is HTTPS whatever the socket is.
	w("  js_var $vip;\n")
	// $pdv_via and $pdv_access (round 14d): set by route.js for the one request
	// of the console route (13.16), empty everywhere else. nginx sends no header
	// whose value is empty, so Ulvo-Via and Ulvo-Access are never sent to the
	// daemon on another listener or route.
	w("  js_var $pdv_via;\n  js_var $pdv_access;\n")
	w("  map \"$server_addr:$server_port\" $edge { default 0;%s }\n", c.edgeKey())
	w(`  map $remote_addr $peer { ~^::ffff:(?<v4>[0-9.]+)$ $v4; default $remote_addr; }
  map $vip $client { "" $peer; default $vip; }
  map $edge $fproto { 1 https; default $scheme; }
  map $http_upgrade $bad_upgrade { default 1; "" 0; ~*^websocket$ 0; }
  map $http_upgrade $conn_up { default ""; ~*^websocket$ upgrade; }
  map $dkey $pd_client { "" ""; default $client; }
  map $dkey $pd_scheme { "" ""; default $fproto; }
  map $dkey $pd_rid { "" ""; default $request_id; }
  map "$upstream_connect_time:$upstream_status" $stop { volatile; default 0; "~^[^:]*[0-9][^:]*:.*504$" 504; "~^[^:]*[0-9][^:]*:" 502; }
  map "$shm:$upstream_http_x_frame_options:$nd1" $o_xfo { default ""; "~^d::$" SAMEORIGIN; "~^s::$" DENY; }
  map "$shm:$upstream_http_x_content_type_options:$nd0" $o_xcto { default ""; "~^[ds]::$" nosniff; }
  map "$shm:$upstream_http_referrer_policy:$nd2" $o_ref { default ""; "~^[ds]::$" strict-origin-when-cross-origin; }
  map "$hsts:$shm:$upstream_http_strict_transport_security" $o_hsts { default ""; "~^1:d:$" "max-age=31536000"; "~^1:s:$" "max-age=31536000; includeSubDomains"; }
  map "$shm:$upstream_http_cross_origin_opener_policy:$nd3" $o_coop { default ""; "~^s::$" same-origin; }
  map "$shm:$upstream_http_permissions_policy:$nd4" $o_perm { default ""; "~^s::$" "camera=(), microphone=(), geolocation=(), payment=()"; }
`)
	// What the log line holds of a visitor is cut HERE, before it reaches the
	// socket (round 15e, S8, S9, S24): the path without its query and at 512
	// bytes ($request_uri would carry the query), the user agent at 256, the
	// referer reduced to scheme://host (a referer with user information, a
	// host over 128 bytes or another scheme is empty), the host at 253, the
	// method at 16. With escape=json the worst line stays under 8192 bytes. The
	// only headers in the format are User-Agent and Referer.
	w(`  map $request_uri $pd_path { default ""; "~^(?<pdp>[^?]{0,512})" $pdp; }
  map $http_user_agent $pd_ua { default ""; "~^(?<pdu>.{0,256})" $pdu; }
  map $http_referer $pd_rf { default ""; "~*^(?<pdr>https?://[^/?#@]{1,128})(?:[/?#]|$)" $pdr; }
  map $host $pd_host { default ""; "~^(?<pdh>.{0,253})" $pdh; }
  map $request_method $pd_method { default ""; "~^(?<pdm>.{1,16})" $pdm; }
  map $upstream_connect_time $pd_cc { default ok; "" none; "~(^|[ ,:])-$" fail; }
  map $upstream_header_time $pd_hh { default got; "" none; "~(^|[ ,:])-$" fail; }
  map "$upstream_status:$upstream_http_ulvo_reason" $wake_why { default wake_refused; "~^504:" wake_timeout; "~^503:wake_timeout$" wake_timeout; "~^503:busy$" busy; }
  map $upstream_http_ulvo_backend $wake_addr { default ""; "~^(?<wa>(?:[0-9]{1,3}[.]){3}[0-9]{1,3}:[0-9]{1,5}|[[][0-9a-fA-F:.]+[]]:[0-9]{1,5})$" $wa; }
  map "$why$status:$pd_cc:$pd_hh:$rid" $pd_reason {
    default "";
    "~^[123]" "";
    "~^rule" rule;
    "~^address" address;
    "~^origin_lock" origin_lock;
    "~^password_wrong" password_wrong;
    "~^password" password;
    "~^rate" rate;
    "~^busy" busy;
    "~^wake_timeout" wake_timeout;
    "~^wake_refused" wake_refused;
    "~^400:" bad_request;
    "~^503:none:none:" no_backend;
    "~^502:fail:" connect_refused;
    "~^502:ok:fail:" backend_closed;
    "~^504:ok:fail:" response_timeout;
    "~^413:none:" body_too_large;
  }
`)
	// The order is the contract of lines.go (S9): the prefix the Meter counts
	// from (id, status, duration, bytes in and out, backend) comes first, then
	// the reason, the small fields, and the path LAST of the text, so that a
	// cut loses only its end. $dec stays last: it only has to run in the log
	// phase.
	w(`  log_format ulvo escape=json '{"id":"$rid","s":$status,"d":$request_time,"i":$request_length,"o":$bytes_sent,"b":"$upstream_addr","n":"$pd_reason","t":$msec,"m":"$pd_method","h":"$pd_host","c":"$client","r":"$request_id","u":"$upstream_response_time","ua":"$pd_ua","rf":"$pd_rf","p":"$pd_path","z":"$dec"}';
  access_log syslog:server=unix:%s/log.sock,nohostname,tag=p ulvo;
`, c.Dir)
	w("  server {\n    listen unix:%s/ctl.sock;\n    access_log off;\n    client_max_body_size 1m;\n    client_body_buffer_size 1m;\n", c.Dir)
	// A worker allocates PCRE's match buffer at its first regular expression and
	// keeps it for life. Allocated during a burst it lies at the top of the heap
	// and holds all memory below it. The adapter's first call to a worker comes
	// before that: this line uses a map with an expression in it, for the buffer.
	w("    set $warm $pd_method;\n")
	// stub_status only here: this server listens on a Unix socket, never on a port.
	w("    location = /set { js_content d.ctl; }\n    location = /inflight { js_content d.inflight; }\n    location = /zones { js_content d.zones; }\n    location = /full { js_content d.full; }\n    location = /reap { js_content d.reap; }\n    location = /stub { stub_status; }\n  }\n")
	var httpL, httpsL, edgeL *listenSpec
	for i := range c.Listeners {
		switch {
		case c.Listeners[i].Edge:
			edgeL = &c.Listeners[i]
		case c.Listeners[i].TLS:
			httpsL = &c.Listeners[i]
		default:
			httpL = &c.Listeners[i]
		}
	}
	locs := c.locations()
	// The edge listener is a second socket of the plain server, not a server of its
	// own: a copy of the locations costs the worker over a megabyte (round 14a,
	// finding 23). $edge tells the socket by the address the visitor connected to.
	edgeListen := ""
	if edgeL != nil {
		edgeListen = "    " + c.listen(*edgeL, true) + "\n"
	}
	w("  server {\n    %s\n%s    server_name _;\n%s%s%s  }\n", c.listen(*httpL, true), edgeListen, errorPages, errorPagesDial, locs)
	w("  server { %s ssl_reject_handshake on; }\n", c.listen(*httpsL, true))
	w("  server {\n    %s\n    http2 on;\n    server_name ~^.+$;\n    ssl_certificate data:$cert;\n    ssl_certificate_key data:$key;\n%s%s%s  }\n",
		c.listen(*httpsL, false), errorPages, errorPagesDial, locs)
	w("}\n")
	return b.String()
}

// locations are the answers without a backend and the tier locations; each
// public server has its own copy (a location cannot be shared by servers).
func (c confParams) locations() string {
	att := c.Limits.DialAttempts
	var tb strings.Builder
	tw := func(f string, a ...any) { fmt.Fprintf(&tb, f, a...) }
	// nginx compares Content-Length with the limit of the location it matched
	// when the request arrives (location /) and again after each rewrite, and
	// the server's default is 1m: without this line every body over 1 MiB would
	// be refused with 413 before the tier location (which sets the route's
	// limit) is reached, and the redirect, 404 and 503 answers would be 413
	// too. A request answered here is not read: nginx drops the connection
	// after a bounded lingering close (lingering_time, 30 s).
	tw("    client_max_body_size 0;\n")
	// Every location of ours is internal: a visitor's direct request for one of
	// them is nginx's own 404 and never reaches an answer (or a route's rule).
	for _, a := range actions {
		tw("    location = /.ulvo-act/%s { internal; return %d \"%s\\n\"; }\n", a.name, a.code, a.text)
	}
	// The 403 of an address rule has the fixed text of 13.12, as 401 and 429
	// have theirs: no newline.
	tw("    location = /.ulvo-act/403 { internal; return 403 \"403 Forbidden\"; }\n")
	tw("    location = /.ulvo-act/308 { internal; return 308 https://$host$request_uri; }\n")
	// Round 15f-2: the refusals of the password, the rate and the requests in
	// flight. 401 and 429 are never cached; the realm is checked by pattern.
	tw("    location = /.ulvo-act/401 { internal; add_header WWW-Authenticate 'Basic realm=\"$realm\", charset=\"UTF-8\"' always; add_header Cache-Control no-store always; return 401 \"401 Unauthorized\"; }\n")
	tw("    location = /.ulvo-act/429 { internal; add_header Retry-After $retry always; add_header Cache-Control no-store always; return 429 \"429 Too Many Requests\"; }\n")
	tw("    location = /.ulvo-act/busy { internal; return 503 \"service busy\"; }\n")
	// Round 11a: the visitor's answer to a wake that failed (timeout, refusal,
	// busy): the answer of /.ulvo-act/503 with Retry-After; the reason is in $why.
	tw("    location = /.ulvo-act/wake { internal; add_header Retry-After 5 always; return 503 \"service unavailable\\n\"; }\n")
	if c.Wake {
		tw("%s", c.wakeLocations())
	}
	tw("    location = /.ulvo-act/rule {\n      internal;\n%s      js_content d.answer;\n    }\n", ngxDefaultHeaders)
	// The reserved prefixes belong to us whole: a path under them that is no action is never a route.
	tw("    location ^~ /.ulvo-act/ { internal; return 404; }\n    location ^~ /.ulvo-tier/ { internal; return 404; }\n")
	// The decision is made in this location only: an error_page redirect of a
	// refused request goes to an exact location above and never routes.
	tw("    location / {%s    }\n", front)
	common := c.proxyCommon()
	var wakeTiers []int64 // the body tiers of the hold's locations: none while no route sleeps
	if c.Wake {
		wakeTiers = bodyTiers
	}
	for ti, ts := range timeTiers {
		for k := 1; k < att; k++ {
			tw("    location @n%d_%d {\n      proxy_read_timeout %ds;\n      js_header_filter d.hdr;\n", ti, k, ts)
			tw("      if ($stop = 504) { return 504 \"gateway timeout\\n\"; }\n      if ($stop = 502) { return 502 \"bad gateway\\n\"; }\n")
			tw("      if ($b%d = \"\") { return 502 \"bad gateway\\n\"; }\n%s%s", k, common, errorPages)
			if k+1 < att {
				tw("      error_page 502 504 = @n%d_%d;\n", ti, k+1)
			} else {
				tw("%s", errorPagesDial)
			}
			tw("      proxy_pass http://$b%d$up_uri;\n    }\n", k)
		}
		for bi, bs := range bodyTiers {
			tw("    location = /.ulvo-tier/%d_%d {\n      internal;\n      if ($act != proxy) { return 404 \"unknown host\\n\"; }\n      client_max_body_size %d;\n      proxy_read_timeout %ds;\n      js_header_filter d.hdr;\n      set $x $inc;\n      if ($act = busy) { rewrite ^ /.ulvo-act/busy last; }\n%s%s", bi, ti, bs, ts, common, errorPages)
			if att > 1 {
				tw("      error_page 502 504 = @n%d_1;\n", ti)
			} else {
				tw("%s", errorPagesDial)
			}
			tw("      proxy_pass http://$b0$up_uri;\n    }\n")
		}
		// Round 11a: the same tiers for a route that sleeps. The request is held by
		// the wake hub (auth_request) after $inc has counted it, then streamed to
		// the one backend the hub names; no retry chain. The wake's failure is a
		// 401 of the subrequest, and nginx's own 500 (an empty $wb) is a 503 too.
		for bi, bs := range wakeTiers {
			tw("    location = /.ulvo-tier/w%d_%d {\n      internal;\n      if ($act != proxy) { return 404 \"unknown host\\n\"; }\n      client_max_body_size %d;\n      proxy_read_timeout %ds;\n      js_header_filter d.hdr;\n      set $x $inc;\n      if ($act = busy) { rewrite ^ /.ulvo-act/busy last; }\n", bi, ti, bs, ts)
			tw("      auth_request /.ulvo-wake;\n      auth_request_set $wb $wake_addr;\n%s", common)
			tw("      error_page 401 500 =503 /.ulvo-act/wake;\n")
			tw("%s%s", strings.ReplaceAll(strings.ReplaceAll(errorPages, "    error_page 500 /.ulvo-act/500;\n", ""), "    error_page", "      error_page"), strings.ReplaceAll(errorPagesDial, "    error_page", "      error_page"))
			tw("      proxy_pass http://$wb$up_uri;\n    }\n")
		}
	}
	return tb.String()
}

// wakeLocations are the two internal locations of the hold (round 11a): the
// subrequest to the hub and the named location that turns its failure into a
// 401 for auth_request. Neither has the server-level decision, so a subrequest
// does not run the routing again. The hub answers on a Unix socket in the
// plugin's directory; the request has no body and none of the visitor's
// headers, and the id is the proxy's own ($rid, the closed alphabet).
func (c confParams) wakeLocations() string {
	var b strings.Builder
	fmt.Fprintf(&b, `    location = /.ulvo-wake {
      internal;
      proxy_pass http://unix:%s/wake.sock:/wake?id=$rid;
      proxy_pass_request_body off;
      proxy_pass_request_headers off;
      proxy_set_header Host wake;
      proxy_set_header Content-Length "";
      proxy_read_timeout %ds;
      proxy_intercept_errors on;
      error_page 502 503 504 @wakefail;
    }
    location @wakefail { internal; set $why $wake_why; return 401 ""; }
`, c.Dir, maxWakeSeconds+3)
	return b.String()
}
