// Package sdktest is a fake Ulvo core for plugin tests. It serves the plugin
// API (protocol section 6) on a temporary core.sock, enforces capabilities
// and the validation rules of the specification, lets a test call every hook
// of a running plugin, and shows what the plugin published. RunConformance
// (conformance.go) is the conformance suite of section 12.
package sdktest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// ConfigField is a manifest configuration field, as far as the tests need it.
type ConfigField struct {
	Name string
	Type string // string, int, bool, enum, secret, string-list, cidr-list
}

// Manifest holds the data of ulvo-plugin.toml that the fake core checks in
// hello. The SDK does not parse the TOML file; keep this in step with it.
type Manifest struct {
	Name            string
	Version         string
	Protocols       []string
	ExtensionPoints []string
	Capabilities    []string
	Config          []ConfigField
	// Features is the manifest's [proxy] features (protocol 0.3); the hello's
	// must be the same names (case rules_features_hello).
	Features []string
	// Actions are the names of the manifest's actions. The suite runs each
	// one without arguments.
	Actions []string
}

// secretFields are the names of the config fields of type secret.
func (m Manifest) secretFields() []string {
	out := []string{}
	for _, f := range m.Config {
		if f.Type == "secret" {
			out = append(out, f.Name)
		}
	}
	return out
}

// Options configure the fake core.
type Options struct {
	Manifest Manifest
	// Granted are the capabilities the "administrator" grants. Nil: all the
	// manifest asks for. An empty non-nil slice grants none.
	Granted []string
	// Speaks are the protocol versions of the fake core. Default: 0.1.
	Speaks []string
	// Config and ConfigVersion are handed out in hello and GET /config.
	// secret_fields is derived from the manifest's config field types.
	Config        map[string]any
	ConfigVersion int // default 1
	Domains       []sdk.Domain
	TickSeconds   int // default 300
	// HelloError, when set, is what every hello answers (to test how a
	// plugin treats a failed handshake).
	HelloError *sdk.Error
}

// Request is one plugin API call the fake core received.
type Request struct {
	Method    string
	Path      string // without the /plugin/v0 prefix
	RequestID string // the Ulvo-Request-Id header
}

// Core is the fake core. Create it with NewCore.
type Core struct {
	t    testing.TB
	dir  string
	opts Options
	srv  *http.Server
	// autoGrant: Options.Granted was nil, so hello also grants the provider
	// points (edge, dns, certificates) the plugin lists, as the core does
	// from its table entry.
	autoGrant bool

	mu       sync.Mutex
	hellos   []sdk.HelloRequest
	helloOK  chan struct{} // closed at the first successful hello
	statuses []sdk.Status
	policy   *sdk.IngressPolicy
	firewall map[string]sdk.FirewallSources
	state    map[string]json.RawMessage
	reqs     []Request
	certReqs []sdk.ClientCertificateRequest
	hookErrs []sdk.Error
	config   map[string]any
	version  int
	domains  []sdk.Domain
	ca       *testCA
	seq      int
	stall    map[string]bool
	runner   func(context.Context, sdk.Plugin, sdk.Options) error
	px       *proxyState // only when the manifest lists "proxy"
}

// Limits of the key-value store (section 6.6).
const (
	maxStateKeys  = 64
	maxStateValue = 64 << 10
)

// NewCore starts a fake core in a fresh temporary directory. Everything is
// removed when the test ends.
func NewCore(t testing.TB, opts Options) *Core {
	t.Helper()
	autoGrant := opts.Granted == nil
	if autoGrant {
		opts.Granted = slices.Clone(opts.Manifest.Capabilities)
	}
	isProxy := slices.Contains(opts.Manifest.ExtensionPoints, sdk.ExtProxy)
	if len(opts.Speaks) == 0 {
		opts.Speaks = []string{sdk.ProtocolVersion}
	}
	if opts.ConfigVersion == 0 {
		opts.ConfigVersion = 1
	}
	if opts.TickSeconds == 0 {
		opts.TickSeconds = 300
	}
	dir := shortTempDir(t)
	c := &Core{
		t: t, dir: dir, opts: opts, autoGrant: autoGrant,
		helloOK:  make(chan struct{}),
		firewall: map[string]sdk.FirewallSources{},
		state:    map[string]json.RawMessage{},
		config:   opts.Config,
		version:  opts.ConfigVersion,
		domains:  opts.Domains,
		stall:    map[string]bool{},
	}
	ln, err := net.Listen("unix", filepath.Join(dir, sdk.CoreSocket))
	if err != nil {
		t.Fatalf("sdktest: listen: %v", err)
	}
	c.srv = &http.Server{Handler: http.HandlerFunc(c.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = c.srv.Serve(ln) }()
	if isProxy {
		c.startProxy()
	}
	t.Cleanup(func() {
		_ = c.srv.Close()
		_ = os.RemoveAll(dir)
	})
	return c
}

// shortTempDir makes a private directory with a short path: macOS limits the
// path of a Unix socket to about 104 bytes.
func shortTempDir(t testing.TB) string {
	t.Helper()
	base := os.TempDir()
	if len(base) > 60 {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "pp")
	if err != nil {
		t.Fatalf("sdktest: temp dir: %v", err)
	}
	return dir
}

// Dir is the plugin directory (ULVO_PLUGIN_DIR) of this core.
func (c *Core) Dir() string { return c.dir }

// Options returns the options the core was created with.
func (c *Core) Options() Options { return c.opts }

// --- what the core records ---

// Hellos returns every hello request received.
func (c *Core) Hellos() []sdk.HelloRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.hellos)
}

// Status returns the last status the plugin reported.
func (c *Core) Status() (sdk.Status, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.statuses) == 0 {
		return sdk.Status{}, false
	}
	return c.statuses[len(c.statuses)-1], true
}

// Statuses returns every status the plugin reported, in order.
func (c *Core) Statuses() []sdk.Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.statuses)
}

// HelloCalls returns how many hello calls arrived, answered or not. A
// plugin calls hello once (section 4).
func (c *Core) HelloCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.reqs {
		if r.Path == "/hello" {
			n++
		}
	}
	return n
}

// IngressPolicy returns the plugin's current ingress policy.
func (c *Core) IngressPolicy() (sdk.IngressPolicy, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.policy == nil {
		return sdk.IngressPolicy{}, false
	}
	return *c.policy, true
}

// FirewallSources returns the sets the plugin published, by name.
func (c *Core) FirewallSources() map[string]sdk.FirewallSources {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]sdk.FirewallSources, len(c.firewall))
	for k, v := range c.firewall {
		out[k] = v
	}
	return out
}

// State returns the value stored under key.
func (c *Core) State(key string) (json.RawMessage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.state[key]
	return slices.Clone(v), ok
}

// ClientCertificateRequests returns the requests for client certificates.
func (c *Core) ClientCertificateRequests() []sdk.ClientCertificateRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.certReqs)
}

// Requests returns every plugin API call received, in order.
func (c *Core) Requests() []Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.reqs)
}

// HookErrors returns every error body a plugin answered to a hook call made
// through this Core.
func (c *Core) HookErrors() []sdk.Error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.hookErrs)
}

// SetConfig changes what GET /config returns.
func (c *Core) SetConfig(cfg map[string]any, version int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config, c.version = cfg, version
}

// SetDomains changes what GET /domains returns.
func (c *Core) SetDomains(d []sdk.Domain) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.domains = slices.Clone(d)
}

// Stall makes the core hold the next calls to the plugin API path (for
// example "/domains") until the caller's request is cancelled. It is for
// tests of cancellation.
func (c *Core) Stall(path string, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stall[path] = on
}

// --- the plugin API ---

func (c *Core) reply(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (c *Core) fail(w http.ResponseWriter, e *sdk.Error) { c.reply(w, statusOf(e.Code), e) }

func (c *Core) invalid(w http.ResponseWriter, format string, a ...any) {
	c.fail(w, sdk.Errorf(sdk.CodeInvalid, format, a...))
}

func (c *Core) granted(capability string) bool { return slices.Contains(c.opts.Granted, capability) }

// capability maps a call to the capability it needs ("" for none),
// following the table of section 6.
func capability(method, path string) string {
	switch {
	case path == "/domains":
		return sdk.CapDomainsRead
	case path == "/ingress-policy", path == "/client-certificates":
		return sdk.CapIngressPolicy
	case strings.HasPrefix(path, "/firewall-sources/"):
		return sdk.CapFirewallSources
	case strings.HasPrefix(path, "/proxy/"):
		return sdk.CapProxy
	}
	return ""
}

func (c *Core) serve(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, sdk.PluginAPIPrefix)
	if !ok || path == "" || path[0] != '/' {
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "unknown path"))
		return
	}
	c.mu.Lock()
	c.reqs = append(c.reqs, Request{Method: r.Method, Path: path, RequestID: r.Header.Get(sdk.HeaderRequestID)})
	stall := c.stall[path]
	c.mu.Unlock()
	if stall {
		<-r.Context().Done()
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, sdk.MaxBodyBytes+1))
	if err != nil || len(body) > sdk.MaxBodyBytes {
		c.invalid(w, "body larger than 1 MiB or unreadable")
		return
	}
	if len(bytes.TrimSpace(body)) == 0 && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		body = []byte("{}") // an empty request body means {} (section 3)
	}
	if need := capability(r.Method, path); need != "" && !c.granted(need) {
		c.fail(w, sdk.Errorf(sdk.CodeCapabilityDenied, "capability %q was not granted", need))
		return
	}
	switch {
	case path == "/hello" && r.Method == http.MethodPost:
		c.hello(w, body)
	case path == "/status" && r.Method == http.MethodPut:
		c.putStatus(w, body)
	case path == "/config" && r.Method == http.MethodGet:
		c.mu.Lock()
		resp := configAnswer{Config: c.config, SecretFields: c.opts.Manifest.secretFields(), ConfigVersion: c.version}
		c.mu.Unlock()
		c.reply(w, 200, resp)
	case path == "/domains" && r.Method == http.MethodGet:
		c.mu.Lock()
		d := slices.Clone(c.domains)
		c.mu.Unlock()
		if d == nil {
			d = []sdk.Domain{}
		}
		c.reply(w, 200, sdk.DomainsResponse{Domains: d})
	case path == "/ingress-policy" && r.Method == http.MethodPut:
		c.putPolicy(w, body)
	case path == "/ingress-policy" && r.Method == http.MethodDelete:
		c.mu.Lock()
		had := c.policy != nil
		c.policy = nil
		c.mu.Unlock()
		c.deleted(w, had)
	case path == "/client-certificates" && r.Method == http.MethodPost:
		c.clientCert(w, body)
	case c.px != nil && r.Method == http.MethodGet && strings.HasPrefix(path, "/proxy/certificates/"):
		c.proxyCertificate(w, strings.TrimPrefix(path, "/proxy/certificates/"))
	case c.px != nil && r.Method == http.MethodPost && path == "/proxy/wake":
		c.proxyWake(w, body)
	case c.px != nil && r.Method == http.MethodPost && path == "/proxy/requests":
		c.proxyRequests(w, body)
	case strings.HasPrefix(path, "/firewall-sources/"):
		c.firewallSources(w, r.Method, strings.TrimPrefix(path, "/firewall-sources/"), body)
	case path == "/state" && r.Method == http.MethodGet:
		c.mu.Lock()
		keys := make([]string, 0, len(c.state))
		for k := range c.state {
			keys = append(keys, k)
		}
		c.mu.Unlock()
		slices.Sort(keys)
		c.reply(w, 200, struct {
			Keys []string `json:"keys"`
		}{keys})
	case strings.HasPrefix(path, "/state/"):
		c.stateKey(w, r.Method, strings.TrimPrefix(path, "/state/"), body)
	default:
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "unknown call"))
	}
}

// deleted answers a DELETE: removing something that does not exist succeeds
// (section 3).
func (c *Core) deleted(w http.ResponseWriter, _ bool) {
	c.reply(w, 200, struct{}{})
}

// configAnswer is the "config" part of hello, GET /config and config-changed.
type configAnswer struct {
	Config        map[string]any `json:"config"`
	SecretFields  []string       `json:"secret_fields"`
	ConfigVersion int            `json:"config_version"`
}

// statusOf is the table of section 3, kept here on purpose: the fake core
// does not use the SDK's own table, so the two check each other.
func statusOf(code sdk.Code) int {
	switch code {
	case sdk.CodeInvalid:
		return 400
	case sdk.CodeCapabilityDenied:
		return 403
	case sdk.CodeNotFound:
		return 404
	case sdk.CodeConflict:
		return 409
	case sdk.CodeNotApplicable:
		return 422
	case sdk.CodeUnsupportedVersion:
		return 426
	case sdk.CodeUnavailable:
		return 503
	}
	return 500
}

var keyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func parseVersion(s string) (major, minor int, ok bool) {
	a, b, found := strings.Cut(s, ".")
	if !found {
		return 0, 0, false
	}
	var err1, err2 error
	major, err1 = strconv.Atoi(a)
	minor, err2 = strconv.Atoi(b)
	return major, minor, err1 == nil && err2 == nil && major >= 0 && minor >= 0
}

func (c *Core) hello(w http.ResponseWriter, body []byte) {
	if c.opts.HelloError != nil {
		c.fail(w, c.opts.HelloError)
		return
	}
	var req sdk.HelloRequest
	if err := json.Unmarshal(body, &req); err != nil {
		c.invalid(w, "hello body is not valid JSON")
		return
	}
	if req.ExtensionPoints == nil || req.Protocols == nil {
		c.invalid(w, "protocols and extension_points must be lists (use [], not null)")
		return
	}
	m := c.opts.Manifest
	if req.Name != m.Name || req.Version != m.Version {
		c.invalid(w, "name and version must equal the manifest")
		return
	}
	for _, e := range req.ExtensionPoints {
		if !slices.Contains(m.ExtensionPoints, e) {
			c.invalid(w, "extension point %q is not in the manifest", e)
			return
		}
	}
	best, bmaj, bmin := "", -1, -1
	for _, v := range req.Protocols {
		if !slices.Contains(c.opts.Speaks, v) {
			continue
		}
		maj, mn, ok := parseVersion(v)
		if ok && (maj > bmaj || maj == bmaj && mn > bmin) {
			best, bmaj, bmin = v, maj, mn
		}
	}
	if best == "" {
		c.fail(w, &sdk.Error{Code: sdk.CodeUnsupportedVersion, Message: "no common protocol version", Supported: c.opts.Speaks})
		return
	}
	c.mu.Lock()
	c.hellos = append(c.hellos, req)
	granted := slices.Clone(c.opts.Granted)
	if c.autoGrant {
		for _, p := range []string{sdk.ExtEdge, sdk.ExtDNS, sdk.ExtCertificates} {
			if slices.Contains(req.ExtensionPoints, p) && !slices.Contains(granted, p) {
				granted = append(granted, p)
			}
		}
	}
	resp := struct {
		Protocol     string   `json:"protocol"`
		Capabilities []string `json:"capabilities"`
		configAnswer
		Server sdk.ServerInfo `json:"server"`
	}{
		Protocol: best, Capabilities: granted,
		configAnswer: configAnswer{Config: c.config, SecretFields: m.secretFields(), ConfigVersion: c.version},
		Server:       sdk.ServerInfo{UlvoVersion: "0.1.0-test", TickSeconds: c.opts.TickSeconds},
	}
	if resp.Capabilities == nil {
		resp.Capabilities = []string{}
	}
	select {
	case <-c.helloOK:
	default:
		close(c.helloOK)
	}
	c.mu.Unlock()
	c.reply(w, 200, resp)
}

func (c *Core) putStatus(w http.ResponseWriter, body []byte) {
	var s sdk.Status
	if err := json.Unmarshal(body, &s); err != nil {
		c.invalid(w, "status body is not valid JSON")
		return
	}
	if !slices.Contains([]string{sdk.StateOK, sdk.StateDegraded, sdk.StateFailing}, s.State) {
		c.invalid(w, "state must be ok, degraded or failing")
		return
	}
	if len([]rune(s.Message)) > sdk.MaxStatusMessage || strings.ContainsAny(s.Message, "\r\n") {
		c.invalid(w, "message must be one line of at most 200 characters")
		return
	}
	c.mu.Lock()
	c.statuses = append(c.statuses, s)
	c.mu.Unlock()
	c.reply(w, 200, struct{}{})
}

// validCIDRs checks a list of ranges: 1 to 1024 entries.
func validCIDRs(list []string) error {
	if len(list) == 0 {
		return fmt.Errorf("the list of sources must not be empty")
	}
	if len(list) > 1024 {
		return fmt.Errorf("at most 1024 entries")
	}
	for _, s := range list {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("%q is not a CIDR range", s)
		}
	}
	return nil
}

func (c *Core) putPolicy(w http.ResponseWriter, body []byte) {
	var raw struct {
		AllowedSources       json.RawMessage `json:"allowed_sources"`
		VisitorAddressHeader string          `json:"visitor_address_header"`
		ClientCAPEM          string          `json:"client_ca_pem"`
		ValidSeconds         int             `json:"valid_seconds"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		c.invalid(w, "policy body is not valid JSON")
		return
	}
	p := sdk.IngressPolicy{
		VisitorAddressHeader: raw.VisitorAddressHeader,
		ClientCAPEM:          raw.ClientCAPEM,
		ValidSeconds:         raw.ValidSeconds,
	}
	present := len(raw.AllowedSources) > 0 && string(bytes.TrimSpace(raw.AllowedSources)) != "null"
	if present {
		if err := json.Unmarshal(raw.AllowedSources, &p.AllowedSources); err != nil {
			c.invalid(w, "allowed_sources must be a list of strings")
			return
		}
		if err := validCIDRs(p.AllowedSources); err != nil {
			c.invalid(w, "allowed_sources: %v", err)
			return
		}
	}
	if p.VisitorAddressHeader != "" && !present {
		c.invalid(w, "visitor_address_header needs allowed_sources")
		return
	}
	if p.ClientCAPEM != "" {
		blk, _ := pem.Decode([]byte(p.ClientCAPEM))
		if blk == nil || blk.Type != "CERTIFICATE" {
			c.invalid(w, "client_ca_pem is not a PEM certificate")
			return
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			c.invalid(w, "client_ca_pem is not a certificate")
			return
		}
	}
	if p.ValidSeconds < 60 || p.ValidSeconds > 604800 {
		c.invalid(w, "valid_seconds must be 60 to 604800")
		return
	}
	c.mu.Lock()
	c.policy = &p
	c.mu.Unlock()
	c.reply(w, 200, struct{}{})
}

func (c *Core) firewallSources(w http.ResponseWriter, method, name string, body []byte) {
	if !keyPattern.MatchString(name) {
		c.invalid(w, "invalid set name")
		return
	}
	switch method {
	case http.MethodPut:
		var s sdk.FirewallSources
		if err := json.Unmarshal(body, &s); err != nil {
			c.invalid(w, "body is not valid JSON")
			return
		}
		if err := validCIDRs(s.CIDRs); err != nil {
			c.invalid(w, "cidrs: %v", err)
			return
		}
		if s.ValidSeconds < 60 || s.ValidSeconds > 604800 {
			c.invalid(w, "valid_seconds must be 60 to 604800")
			return
		}
		c.mu.Lock()
		c.firewall[name] = s
		c.mu.Unlock()
		c.reply(w, 200, struct{}{})
	case http.MethodDelete:
		c.mu.Lock()
		_, had := c.firewall[name]
		delete(c.firewall, name)
		c.mu.Unlock()
		c.deleted(w, had)
	default:
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "unknown call"))
	}
}

func (c *Core) stateKey(w http.ResponseWriter, method, key string, body []byte) {
	if !keyPattern.MatchString(key) {
		c.invalid(w, "key must match [a-z0-9][a-z0-9._-]{0,63}")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch method {
	case http.MethodGet:
		v, ok := c.state[key]
		if !ok {
			c.fail(w, sdk.Errorf(sdk.CodeNotFound, "no such key"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(v)
	case http.MethodPut:
		if len(body) > maxStateValue || !json.Valid(body) {
			c.invalid(w, "value must be JSON of at most 64 KiB")
			return
		}
		if _, ok := c.state[key]; !ok && len(c.state) >= maxStateKeys {
			// The specification names the limit but not the code; conflict
			// ("the state does not allow it") is the reading used here.
			c.fail(w, sdk.Errorf(sdk.CodeConflict, "at most %d keys", maxStateKeys))
			return
		}
		c.state[key] = slices.Clone(body)
		c.reply(w, 200, struct{}{})
	case http.MethodDelete:
		_, had := c.state[key]
		delete(c.state, key)
		c.deleted(w, had)
	default:
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "unknown call"))
	}
}

// --- client certificates ---

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCA() (*testCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sdktest CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &testCA{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}, nil
}

func (c *Core) clientCert(w http.ResponseWriter, body []byte) {
	var req sdk.ClientCertificateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		c.invalid(w, "body is not valid JSON")
		return
	}
	if req.CommonName == "" || len(req.CommonName) > 64 || req.ValidSeconds < 3600 || req.ValidSeconds > 31536000 {
		c.invalid(w, "common_name (at most 64 characters) and valid_seconds (3600 to 31536000) are required")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ca == nil {
		ca, err := newCA()
		if err != nil {
			c.fail(w, sdk.Errorf(sdk.CodeFailed, "cannot create CA"))
			return
		}
		c.ca = ca
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		c.fail(w, sdk.Errorf(sdk.CodeFailed, "cannot create key"))
		return
	}
	notAfter := time.Now().Add(time.Duration(req.ValidSeconds) * time.Second).UTC().Truncate(time.Second)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: req.CommonName},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.ca.cert, &key.PublicKey, c.ca.key)
	if err != nil {
		c.fail(w, sdk.Errorf(sdk.CodeFailed, "cannot sign certificate"))
		return
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		c.fail(w, sdk.Errorf(sdk.CodeFailed, "cannot encode key"))
		return
	}
	c.certReqs = append(c.certReqs, req)
	resp := sdk.ClientCertificate{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		CAPEM:          c.ca.pem,
		NotAfter:       notAfter,
	}
	c.reply(w, 200, resp)
}

// WaitHello waits until a hello succeeded.
func (c *Core) WaitHello(ctx context.Context) error {
	select {
	case <-c.helloOK:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("no successful hello: %w", ctx.Err())
	}
}
