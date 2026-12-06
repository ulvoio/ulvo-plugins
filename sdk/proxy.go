package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/h1"
)

// Protocol and names.
const (
	// The protocol version is ProtocolVersion (0.4), one for the whole SDK.
	ExtProxy = "proxy"
	CapProxy = "proxy"

	// ListenerEdge is the name of the third listener (protocol 0.4), always
	// last in ListenerNames; FeatureEdge is the feature that makes the core
	// send it and ProxyHost.EdgePeer.
	ListenerEdge = "edge"

	// Hooks (the core calls the plugin).
	HookApply  = "/hook/v0/proxy/apply"  // POST, ProxyTable in, ProxyApplied out
	HookStatus = "/hook/v0/proxy/status" // GET, Status out

	// Plugin API (the plugin calls the core).
	PathCertificates = "/plugin/v0/proxy/certificates/" // GET, + certificate ID; Certificate out
	PathRequests     = "/plugin/v0/proxy/requests"      // POST, NDJSON of Line
	PathWake         = "/plugin/v0/proxy/wake"          // POST, ProxyWakeRequest in, ProxyWakeAnswer out (200, 503, 504)

	// ListenersSocket is the file in the plugin's directory on which the
	// core hands the public listeners over (SCM_RIGHTS), after one JSON line
	// of ListenerNames.
	ListenersSocket = "listeners.sock"

	// Limits.
	MaxTableBytes    = 8 << 20
	MaxRequestsBytes = 1 << 20
	ApplyDeadline    = 30 * time.Second
	StatusDeadline   = 5 * time.Second
)

// Headers the proxy sets on a request to a backend and removes from every
// request of a visitor. No other Ulvo-* name exists.
const (
	HeaderRoute  = "Ulvo-Route"  // the to_daemon key; only to the daemon backend
	HeaderClient = "Ulvo-Client" // the visitor's address; only to the daemon backend
	HeaderScheme = "Ulvo-Scheme" // "http" or "https"; only to the daemon backend
	// HeaderVia is ViaEdge, and HeaderAccess is the value of the one
	// Cf-Access-Jwt-Assertion line, on a request of the edge listener to a
	// daemon route of key "server" that is marked edge (feature "console",
	// PROTOCOL.md 13.16). Never on another listener or route.
	HeaderVia    = "Ulvo-Via"
	HeaderAccess = "Ulvo-Access"
)

// ViaEdge is the only value of HeaderVia.
const ViaEdge = "edge"

// Keys of Route.ToDaemon.
const (
	DaemonServer   = "server"
	DaemonRegistry = "registry"
	DaemonACME     = "acme"
	DaemonNotice   = "notice"
)

// Values of Route.SecurityHeaders.
const (
	HeadersDefault = "default"
	HeadersStrict  = "strict"
	HeadersOff     = "off"
)

// ListenerNames is the one line the core writes on ListenersSocket; the
// descriptors follow in the same order.
type ListenerNames struct {
	Names []string `json:"names"` // "http", "https" and, with feature "edge", "edge" (always last)
}

// Table is the body of the apply hook: everything the proxy serves.
type ProxyTable struct {
	OperationID   string       `json:"operation_id"`
	Generation    uint64       `json:"generation"`
	DaemonBackend string       `json:"daemon_backend"` // "10.90.0.1:7891"
	Limits        ProxyLimits  `json:"limits"`
	Hosts         []ProxyHost  `json:"hosts"`
	Routes        []ProxyRoute `json:"routes"`
	// StripHeaders are request header names the proxy removes from every
	// request of a visitor before it sets its own (lower case). A request
	// with any header that starts with "ulvo-" is refused with 400.
	StripHeaders []string `json:"strip_headers"`
	// Auth are the auth records (passwords) that the routes name by id (round
	// 15f-2, feature "password"). Only the records some sent route names are
	// sent. A record holds a key and hashes, never a password: it is kept out of
	// every log, error and refusal text.
	Auth []ProxyAuthRecord `json:"auth,omitempty"`
	// Edge is set when the listener "edge" exists (protocol 0.4, feature
	// "edge").
	Edge *ProxyEdge `json:"edge,omitempty"`
}

// ProxyEdge describes the edge listener (the core's wire type Edge).
type ProxyEdge struct {
	// VisitorHeader is the one request header the visitor's address is read
	// from on the edge listener (lower case), from the provider's table entry.
	VisitorHeader string `json:"visitor_header"`
	// Sources are the masked address prefixes (both families) of the provider
	// that carries the visitors; at most MaxSources. Feature "lock"
	// (PROTOCOL.md 13.15). Set when the table has an edge peer function or a
	// host with Proxied set.
	Sources []string `json:"sources,omitempty"`
}

// ProxyAuthRecord is one password on the wire (round 15f-2).
type ProxyAuthRecord struct {
	ID    string          `json:"id"` // "a-" and 16 lower-case hex digits
	Realm string          `json:"realm"`
	Key   string          `json:"key"`   // 64 lower-case hex digits
	Users []ProxyAuthUser `json:"users"` // 0..16, sorted by name; 0: nobody gets in
}

// ProxyAuthUser is one user of a ProxyAuthRecord.
type ProxyAuthUser struct {
	Name string `json:"name"`
	Hash string `json:"hash"` // 64 lower-case hex: HMAC-SHA256(key, name ":" password)
}

// ProxyRate is a route's rate on the wire. ID is the origin route's id, so
// routes that inherit one rate share its counters.
type ProxyRate struct {
	ID         string `json:"id"`          // "r-" and 16 hex digits
	Requests   int    `json:"requests"`    // 1..100000
	PerSeconds int    `json:"per_seconds"` // 1 or 60
}

// ProxyInFlight is a route's limit of requests in flight on the wire; ID is
// the origin route's id.
type ProxyInFlight struct {
	ID       string `json:"id"`
	Requests int    `json:"requests"` // 1..10000
}

// ProxyCookies are the flags added to the answer's Set-Cookie lines.
type ProxyCookies struct {
	Secure   bool   `json:"secure,omitempty"`
	HTTPOnly bool   `json:"http_only,omitempty"`
	SameSite string `json:"same_site,omitempty"` // "", "lax", "strict", "none"
}

// ProxyReqHeaders are changes to the request headers: canonical names, each
// list sorted by name.
type ProxyReqHeaders struct {
	Set    [][2]string `json:"set,omitempty"`
	Remove []string    `json:"remove,omitempty"`
}

// ProxyRefusedAuthNotWritten is the Reason of a ProxyRefusedRoute for a route
// closed because the plugin could not write the auth record it names (the
// record is then deleted, so an old password never stays in force).
const ProxyRefusedAuthNotWritten = "auth record not written"

// Limits hold for every route.
type ProxyLimits struct {
	HeaderBytes            int `json:"header_bytes"`
	HeaderTimeoutSeconds   int `json:"header_timeout_seconds"`
	IdleTimeoutSeconds     int `json:"idle_timeout_seconds"`
	BodyIdleTimeoutSeconds int `json:"body_idle_timeout_seconds"`
	DialTimeoutSeconds     int `json:"dial_timeout_seconds"`
	DialAttempts           int `json:"dial_attempts"`
	HTTP2MaxStreams        int `json:"http2_max_streams"`
}

// Host is one name the proxy answers for. TLS is "on" or "off". With "on",
// Certificate is the ID to fetch; a host whose certificate is not ready is
// sent with TLS "off" and a notice route, and must be absent on 443.
type ProxyHost struct {
	Host          string `json:"host"` // exact, or "*.example.com"
	TLS           string `json:"tls"`
	Certificate   string `json:"certificate"`
	RedirectHTTPS bool   `json:"redirect_https"`
	HSTS          bool   `json:"hsts"`
	// Guarded is set when any route of the host has an address rule or an
	// answer of its own after inheritance: the proxy then answers 400 to a
	// path with an ambiguous spelling (protocol 0.3, feature "guard").
	Guarded bool `json:"guarded,omitempty"`
	// StripBasic is set when any route of the host has a password: a Basic
	// Authorization is then removed toward the application on every route of
	// the host (feature "password", round 15f-2).
	StripBasic bool `json:"strip_basic,omitempty"`
	// EdgePeer, when set, makes the host an edge host: it is served on the
	// edge listener to a connection whose peer address is exactly this IPv4
	// address, and to no other. Never set on a wildcard (protocol 0.4).
	EdgePeer string `json:"edge_peer,omitempty"`
	// Proxied is "", ProxiedLock or ProxiedOpen (feature "lock", PROTOCOL.md
	// 13.15). Never set on an edge host or on a host a route sends to the
	// daemon.
	Proxied string `json:"proxied,omitempty"`
}

// Route is one host and path prefix. It has Backends or ToDaemon, never both.
type ProxyRoute struct {
	ID                     string         `json:"id"`
	Host                   string         `json:"host"`
	Path                   string         `json:"path"`
	Backends               []ProxyBackend `json:"backends"`
	ToDaemon               string         `json:"to_daemon"`
	PlainOnly              bool           `json:"plain_only"` // served on port 80 only (acme, notice)
	MaxBodyBytes           int64          `json:"max_body_bytes"`
	ResponseTimeoutSeconds int            `json:"response_timeout_seconds"`
	AllowPlainHTTP         bool           `json:"allow_plain_http"`
	SecurityHeaders        string         `json:"security_headers"`
	// Wake is true for a route that may have no running replica (scale to
	// zero, round 11a): the plugin parks a request that finds no backend and
	// asks the core to start one (PathWake). Only sent to a proxy that names
	// FeatureWake.
	Wake bool `json:"wake"`
	// WakeSeconds is how long a parked request waits for the replica; 0 means
	// DefaultWakeSeconds. Only meaningful with Wake.
	WakeSeconds int `json:"wake_seconds,omitempty"`
	// WakeGroup is an opaque value the core sets per project; the hub only
	// compares it, to keep one project from filling the shared places of
	// parked requests. Only meaningful with Wake.
	WakeGroup string `json:"wake_group,omitempty"`
	// Access is AccessAll, AccessErrors or AccessOff; absent means AccessAll.
	Access string `json:"access,omitempty"`

	// The fields of protocol 0.3, all optional and already resolved by the
	// core (inheritance included); the plugin applies them as they are and
	// installs a route whose field it refuses closed (503), see
	// ProxyApplied.Refused.

	// Exact marks a route that covers its own path only (with or without one
	// trailing slash). Feature "exact".
	Exact bool `json:"exact,omitempty"`
	// Rewrite is the path sent to the backend in place of the route's path;
	// "/" strips it. Feature "rewrite".
	Rewrite string `json:"rewrite,omitempty"`
	// Answer is the route's own answer, given instead of a backend's. Feature
	// "answer".
	Answer *ProxyAnswer `json:"answer,omitempty"`
	// ResponseHeaders are changes to the answer's headers. Feature
	// "response_headers".
	ResponseHeaders *ProxyHeaders `json:"response_headers,omitempty"`
	// NoDefaultHeaders are the names (lower case) the rule changed, which the
	// default security headers must leave alone.
	NoDefaultHeaders []string `json:"no_default_headers,omitempty"`
	// Allow and Deny are address ranges in stored form (masked, IPv4 written
	// as IPv4); the peer of the socket is checked, never a header. AllowSet
	// is true with an empty Allow: everyone. Feature "address".
	Allow    []string `json:"allow,omitempty"`
	AllowSet bool     `json:"allow_set,omitempty"`
	Deny     []string `json:"deny,omitempty"`

	// Round 15f-2 (protocol 0.3, additive); each is sent only to a plugin that
	// declared its feature.
	//
	// Auth is the id of an entry of ProxyTable.Auth: the route asks for a
	// password (feature "password"). A route with Auth also gets the cache rule,
	// and the core sends AllowPlainHTTP false whenever Auth is set.
	Auth string `json:"auth,omitempty"`
	// Rate and MaxRequests carry the origin route's id so that routes that
	// inherit one limit share it (features "rate" and "max_requests").
	Rate        *ProxyRate     `json:"rate,omitempty"`
	MaxRequests *ProxyInFlight `json:"max_requests,omitempty"`
	// Cookies are the flags added to the answer's Set-Cookie lines (feature
	// "cookies"); RequestHeaders are the changes to the request (feature
	// "request_headers"). ResponseTimeoutSeconds may be 3600 with the feature
	// "long_timeout".
	Cookies        *ProxyCookies    `json:"cookies,omitempty"`
	RequestHeaders *ProxyReqHeaders `json:"request_headers,omitempty"`

	// Round 15f-3. Guards is set by the core on a route whose own rule sets an
	// address rule, a password, a fixed status or redirect, a rate or
	// max_requests (feature "guard"); a route that only inherits a guard does
	// not carry it. On a guarded host the proxy answers 400 to a path that such
	// a route covers only when case is ignored (pathrule.Fold; protocol
	// 13.12). The core decides it from the rule before any closing: a route
	// sent closed, or one the plugin refuses, keeps it. The proxy uses the flag
	// as sent and derives nothing.
	Guards bool `json:"guards,omitempty"`
}

// ProxyAnswer is a route's own answer: a refusal (Location empty, status 400
// to 599 without 401 and 407) or a redirect (Location set, status 301, 302,
// 307 or 308; with KeepPath the rest of the cleaned path and the query are
// appended).
type ProxyAnswer struct {
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	KeepPath bool   `json:"keep_path,omitempty"`
}

// ProxyHeaders are response header changes: Set replaces, Add appends, Remove
// removes. Each list is sorted by name.
type ProxyHeaders struct {
	Set    [][2]string `json:"set,omitempty"`
	Add    [][2]string `json:"add,omitempty"`
	Remove []string    `json:"remove,omitempty"`
}

// Backend is one ready replica.
type ProxyBackend struct {
	Addr   string `json:"addr"` // "10.88.3.7:8080"
	Weight int    `json:"weight"`
}

// Applied is the answer of the apply hook: the proxy serves this generation.
type ProxyApplied struct {
	Generation uint64 `json:"generation"`
	// RuleRoutes is the number of routes the plugin loaded with rule fields;
	// the core compares it with what it sent (always present, 0 is a value).
	RuleRoutes int `json:"rule_routes"`
	// Refused lists the routes the plugin installed closed (they answer 503)
	// because it refused a rule field; every other route is applied.
	Refused []ProxyRefusedRoute `json:"refused,omitempty"`
}

// ProxyRefusedRoute is a route installed closed, with the field and why.
type ProxyRefusedRoute struct {
	ID     string `json:"id"`
	Field  string `json:"field"`
	Reason string `json:"reason"` // at most MaxRefusedReason bytes
}

// MaxRefusedReason is the longest Reason of a ProxyRefusedRoute, in bytes.
const MaxRefusedReason = 200

// Features a proxy plugin names in its hello (the closed set of protocol
// 0.3). The manifest's [proxy] features must list the same names.
const (
	FeatureExact           = "exact"
	FeatureRewrite         = "rewrite"
	FeatureAnswer          = "answer"
	FeatureResponseHeaders = "response_headers"
	FeatureAddress         = "address"
	FeatureGuard           = "guard"
	FeaturePassword        = "password"
	FeatureRate            = "rate"
	FeatureMaxRequests     = "max_requests"
	FeatureCookies         = "cookies"
	FeatureRequestHeaders  = "request_headers"
	FeatureLongTimeout     = "long_timeout"
	// FeatureWeights: each request picks a backend with probability
	// weight/sum (weights 1 to 256); a weight change needs no reload and
	// touches no open connection (PROTOCOL.md 13.5).
	FeatureWeights = "weights"
	// FeatureEdge (protocol 0.4): the proxy serves the edge listener by the
	// six rules of PROTOCOL.md 13.14. The core sends ProxyTable.Edge,
	// ProxyHost.EdgePeer and the listener "edge" only to a proxy that names it.
	FeatureEdge = "edge"
	// FeatureLock: the proxy keeps the six rules of PROTOCOL.md 13.15 for a
	// host marked Proxied. The core sends ProxyEdge.Sources and
	// ProxyHost.Proxied only to a proxy that names it.
	FeatureLock = "lock"
	// FeatureConsole (round 14d): the proxy admits a daemon route of key
	// "server" on the edge listener, for a host marked edge, and sends
	// HeaderVia and HeaderAccess (PROTOCOL.md 13.16).
	FeatureConsole = "console"
	// FeatureWake (round 11a): the proxy parks a request of a route with
	// Wake and no backend, and calls the core on PathWake (ProxyWake).
	FeatureWake = "wake"
)

// DefaultWakeSeconds is the wait of a parked request when
// ProxyRoute.WakeSeconds is 0.
const DefaultWakeSeconds = 30

// ProxyWakeRequest is the body of the call on PathWake: the route to wake.
type ProxyWakeRequest struct {
	ID string `json:"id"`
}

// ProxyWakeAnswer is the answer of the core to a wake call. Ready is true
// when a replica runs; else Reason says why not (ReasonWakeRefused or
// ReasonWakeTimeout) and Message is for the log, never for the visitor.
type ProxyWakeAnswer struct {
	Ready   bool   `json:"ready"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// Values of ProxyHost.Proxied, and the most entries of ProxyEdge.Sources (and
// of EdgeResponse.Sources).
const (
	ProxiedLock = "lock"
	ProxiedOpen = "open"
	MaxSources  = 64
)

// Status is the answer of the status hook.
type ProxyStatus struct {
	Running         bool      `json:"running"`
	Software        string    `json:"software"`
	SoftwareVersion string    `json:"software_version"`
	Generation      uint64    `json:"generation"`
	Since           time.Time `json:"since"`
	Routes          int       `json:"routes"`
	Backends        int       `json:"backends"`
	Workers         int       `json:"workers"`
	OldWorkers      int       `json:"old_workers"`
	LastError       string    `json:"last_error"`

	// Round 15f-2, all optional: the plugin's counters for the problems the
	// core shows.
	ReloadsLastHour    int      `json:"reloads_last_hour,omitempty"`    // restarts of the proxy's worker for a change of the limits; nginx 0
	ZonesFull          []string `json:"zones_full,omitempty"`           // zones full, refused or evicted since the last status call: authfail, rate, busy (PROTOCOL 13.13), and the plugin's own names
	Evictions          int64    `json:"evictions,omitempty"`            // counters evicted from a full table, where the proxy can count them, else 0: a core must not rely on it
	CookieLinesRemoved int64    `json:"cookie_lines_removed,omitempty"` // lines removed for want of a parse, in total
	CookieFilterFailed int64    `json:"cookie_filter_failed,omitempty"` // answers whose Set-Cookie were all removed
	ScriptFailures     int64    `json:"script_failures,omitempty"`      // the fixed markers counted
}

// Certificate is the answer of the certificates call.
type ProxyCertificate struct {
	ChainPEM      string `json:"chain_pem"`
	PrivateKeyPEM string `json:"private_key_pem"`
}

// Line is one line of the requests call. With Method set it is a request
// line; with only ID and InFlight it is a gauge; with ID and Counters it is
// a route's counter line; with only Proxy it is the proxy line (no ID).
type ProxyLine struct {
	ID         string    `json:"id,omitempty"`
	Time       time.Time `json:"time,omitzero"`
	Method     string    `json:"method,omitempty"`
	Host       string    `json:"host,omitempty"`
	Path       string    `json:"path,omitempty"` // no query string
	Status     int       `json:"status,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	BytesIn    int64     `json:"bytes_in,omitempty"`
	BytesOut   int64     `json:"bytes_out,omitempty"`
	Client     string    `json:"client,omitempty"`
	Backend    string    `json:"backend,omitempty"`
	RequestID  string    `json:"request_id,omitempty"`
	// Reason is one of the Reason* values; UserAgent and Referer (scheme and
	// host only) are sent only for a route whose settings keep them;
	// UpstreamMS is the backend's time to answer. All four may be left out.
	Reason     string `json:"reason,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	Referer    string `json:"referer,omitempty"`
	UpstreamMS int64  `json:"upstream_ms,omitempty"`
	InFlight   *int   `json:"in_flight,omitempty"`
	// Counters and Proxy are the counter line and the proxy line (traffic.go).
	Counters *RouteCounters `json:"counters,omitempty"`
	Proxy    *ProxyCounters `json:"proxy,omitempty"`
}

// ProxyProvider implements the proxy extension point (protocol 0.3).
type ProxyProvider interface {
	// Apply makes the proxy serve the whole table and returns when it does.
	// On an error the table applied last stays in force.
	Apply(ctx context.Context, t ProxyTable) (ProxyApplied, error)
	// Status reports the proxy as it runs now.
	Status(ctx context.Context) (ProxyStatus, error)
}

// Listener is one public listening socket handed over by the core.
type Listener struct {
	Name string // "http" or "https"
	File *os.File
}

// Listeners asks the core for the public listeners (ListenersSocket in the
// plugin's directory). The caller owns the files.
func Listeners(ctx context.Context) ([]Listener, error) {
	dir := os.Getenv(EnvPluginDir)
	if dir == "" {
		return nil, fmt.Errorf("sdk: %s is not set", EnvPluginDir)
	}
	return ListenersIn(ctx, dir)
}

// maxListeners bounds what ListenersIn accepts; the core hands over two or three.
const maxListeners = 8

// ListenersIn is Listeners for the plugin directory dir.
func ListenersIn(ctx context.Context, dir string) ([]Listener, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", filepath.Join(dir, ListenersSocket))
	if err != nil {
		return nil, fmt.Errorf("sdk: connect to %s: %w", ListenersSocket, err)
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.New("sdk: listeners socket is not a Unix socket")
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = uc.SetDeadline(dl)
	} else {
		_ = uc.SetDeadline(time.Now().Add(defaultCallTimeout))
	}
	stop := context.AfterFunc(ctx, func() { _ = uc.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	var (
		line []byte
		fds  []int
	)
	closeFDs := func() {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	}
	buf := make([]byte, 4096)
	oob := make([]byte, syscall.CmsgSpace(4*maxListeners))
	for !bytes.Contains(line, []byte{'\n'}) {
		if len(line) > len(buf) {
			closeFDs()
			return nil, errors.New("sdk: listeners answer has no end of line")
		}
		n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn])
			if perr != nil {
				closeFDs()
				return nil, fmt.Errorf("sdk: listeners answer: %w", perr)
			}
			for _, m := range msgs {
				got, perr := syscall.ParseUnixRights(&m)
				if perr != nil {
					continue
				}
				for _, fd := range got {
					syscall.CloseOnExec(fd)
				}
				fds = append(fds, got...)
			}
		}
		line = append(line, buf[:n]...)
		if err != nil && !bytes.Contains(line, []byte{'\n'}) {
			closeFDs()
			return nil, fmt.Errorf("sdk: read listeners answer: %w", err)
		}
	}
	var names ListenerNames
	if err := json.Unmarshal(line, &names); err != nil || len(names.Names) == 0 || len(names.Names) > maxListeners {
		closeFDs()
		return nil, errors.New("sdk: listeners answer is not a list of names")
	}
	if len(names.Names) != len(fds) {
		closeFDs()
		return nil, fmt.Errorf("sdk: core named %d listeners and sent %d descriptors", len(names.Names), len(fds))
	}
	out := make([]Listener, len(fds))
	for i, fd := range fds {
		out[i] = Listener{Name: names.Names[i], File: os.NewFile(uintptr(fd), "listener-"+names.Names[i])}
	}
	return out, nil
}

// certificateID is what an ID of the table looks like: "sha256:" and hex.
var certificateID = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,128}$`)

// operations of the proxy hooks

func (s *server) proxyApply(ctx context.Context, body []byte) (any, error) {
	var t ProxyTable
	if err := decode(body, &t); err != nil {
		return nil, err
	}
	if err := checkID(t.OperationID); err != nil {
		return nil, err
	}
	return s.p.Proxy.Apply(ctx, t)
}

func (s *server) proxyStatus(ctx context.Context, _ []byte) (any, error) {
	return s.p.Proxy.Status(ctx)
}

// ProxyCertificate fetches the chain and key of a certificate ID of the
// table in force. Never log the answer.
func (c *Client) ProxyCertificate(ctx context.Context, id string) (ProxyCertificate, error) {
	if !certificateID.MatchString(id) {
		return ProxyCertificate{}, Errorf(CodeInvalid, "invalid certificate id")
	}
	var out ProxyCertificate
	err := c.do(ctx, h1.MethodGet, strings.TrimPrefix(PathCertificates, PluginAPIPrefix)+id, nil, &out)
	return out, err
}

// ProxyRequests sends request lines and gauges; at most MaxRequestsBytes
// encoded. The core checks every line and drops what the table in force
// does not allow.
func (c *Client) ProxyRequests(ctx context.Context, lines []ProxyLine) error {
	var chunk []byte
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		err := c.doBody(ctx, h1.MethodPost, strings.TrimPrefix(PathRequests, PluginAPIPrefix), "application/x-ndjson", chunk, nil)
		chunk = chunk[:0]
		return err
	}
	for _, l := range lines {
		b, err := json.Marshal(l)
		if err != nil {
			return fmt.Errorf("sdk: encode request line: %w", err)
		}
		b = append(b, '\n')
		if len(b) > MaxRequestsBytes {
			return Errorf(CodeInvalid, "a request line is larger than 1 MiB")
		}
		if len(chunk)+len(b) > MaxRequestsBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		chunk = append(chunk, b...)
	}
	return flush()
}
