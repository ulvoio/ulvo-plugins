package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

const (
	pluginName    = "cloudflare" // equals ulvo-plugin.toml
	pluginVersion = "0.1.0"
)

var serverIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// options are what a test changes; main uses the zero value plus defaults.
type options struct {
	apiBase      string
	allowPrivate bool // tests only: the fake API is on loopback
	// cloudflared
	bin         string
	secretsDir  string
	metricsAddr string
	childEnv    []string // tests only: extra environment of the child
	backoffMin  time.Duration
	backoffMax  time.Duration
	// timing
	restTTL   time.Duration // a converge with the same hosts is answered from memory this long
	retryWait time.Duration // between the attempts to delete a tunnel (code 1022)
	sleep     func(context.Context, time.Duration) error
	ipsEvery  time.Duration            // between the reads of Cloudflare's address list (default 1 h)
	certsURL  func(team string) string // tests only: where the team's keys are read

	// dns/present: how the value is looked for after the record is made
	// (M8): every dnsPoll for at most dnsWait, then dnsGrace more.
	lookupTXT func(ctx context.Context, name string) ([]string, error)
	dnsSleep  func(context.Context, time.Duration) error
	dnsPoll   time.Duration
	dnsWait   time.Duration
	dnsGrace  time.Duration
	dnsLimit  time.Duration // the whole wait, lookups included, ends by then
}

func (o options) withDefaults() options {
	if o.apiBase == "" {
		o.apiBase = defaultAPIBase
	}
	if o.bin == "" {
		o.bin = "/usr/local/bin/cloudflared"
	}
	if o.secretsDir == "" {
		o.secretsDir = "/run/ulvo-secrets"
	}
	if o.metricsAddr == "" {
		o.metricsAddr = "127.0.0.1:20241"
	}
	if o.backoffMin == 0 {
		o.backoffMin = time.Second
	}
	if o.backoffMax == 0 {
		o.backoffMax = time.Minute
	}
	if o.restTTL == 0 {
		o.restTTL = 2 * time.Minute
	}
	if o.retryWait == 0 {
		o.retryWait = 5 * time.Second
	}
	if o.lookupTXT == nil {
		o.lookupTXT = net.DefaultResolver.LookupTXT
	}
	if o.dnsSleep == nil {
		o.dnsSleep = sleepCtx
	}
	if o.dnsPoll == 0 {
		o.dnsPoll = 2 * time.Second
	}
	if o.dnsWait == 0 {
		o.dnsWait = 90 * time.Second
	}
	if o.dnsGrace == 0 {
		o.dnsGrace = 5 * time.Second
	}
	if o.dnsLimit == 0 {
		o.dnsLimit = 100 * time.Second
	}
	return o
}

// plugin is one connection: one token, one account, at most one tunnel.
type plugin struct {
	opts options

	// mu serialises hooks, actions and configuration changes.
	mu         sync.Mutex
	serverID   string
	connection string
	edgeTarget string
	tunnelOn   bool
	// tunnelStays is what the tunnel's part of the last disconnect left, each
	// with the provider's error (cleaned); the logins' line quotes it.
	tunnelStays []string
	// unreadable holds the zones of this disconnect whose records the token
	// cannot read, so that each is named once.
	unreadable map[string]bool
	accountID  string
	tunnelID   string
	// tunnelChecked is set when ownTunnel has seen tunnelID in this run.
	tunnelChecked bool
	token         string // memory only: set by the first hello, never written
	api           *apiClient
	zoneCache     []zone
	zoneAt        time.Time
	lastErr       string
	cache         cacheEntry
	sup           *supervisor

	// connID is the connection's scope from hello, in the form that goes into
	// comments (see commentScope).
	connID string
	// What the tunnel-off mode learned, for status (memory only).
	lastAddress  string
	hostState    map[string]sdk.EdgeAnswer
	zoneModes    map[string]string // zone name -> SSL/TLS mode, "" when not readable
	denySettings bool              // the last read of a zone's SSL/TLS mode was refused
	denySign     bool              // the last certificate request was refused
	signed       bool              // a certificate was signed with this token in this run
	ips          ipList            // Cloudflare's address ranges, for edge/converge
	denyDNS      bool              // the last list or write of records was refused
	// certs reads the team's keys: a client with no token at all.
	certs *plainClient
	// preserve is the console host whose proof got no answer in the running
	// converge: its route and record stay as they are (console.go).
	preserve map[string]bool
}

func newPlugin(o options) *plugin {
	return &plugin{opts: o.withDefaults()}
}

func (p *plugin) sdkPlugin() sdk.Plugin {
	return sdk.Plugin{
		Name: pluginName, Version: pluginVersion,
		// Rounds 14e to 14h add login, edge-rules, cache and storage; a core
		// that does not ask for them ignores them.
		ExtensionPoints: []string{sdk.ExtEdge, sdk.ExtDNS, sdk.ExtCertificates, sdk.ExtLogin, sdk.ExtEdgeRules, sdk.ExtCache, sdk.ExtStorage},
		Edge:            p, DNS: p, Certificates: p, Cache: p, Storage: p, ConfigChanged: p.configChanged,
		Actions: map[string]sdk.Action{"connect": p.connect, "status": p.status, "disconnect": p.disconnect, "console": p.console},
	}
}

func isOn(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "yes", "1":
		return true
	}
	return false
}

// configChanged takes the hello's configuration (the SDK calls it once
// before any hook is served) and later changes. The token arrives only in the
// first hello of a run: it is kept in memory and never replaced by nothing.
func (p *plugin) configChanged(ctx context.Context, cfg sdk.Config, _ int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id := cfg.ServerID(); !serverIDPattern.MatchString(id) {
		return fmt.Errorf("the server id in hello is not 32 hex digits")
	} else {
		p.serverID = id
	}
	if cfg.ConnectionID() == "" {
		return fmt.Errorf("the connection id in hello is empty")
	}
	p.connID = commentScope(cfg.ConnectionID())
	p.connection = cfg.Connection()
	p.edgeTarget = cfg.EdgeTarget()
	s := cfg.Settings()
	p.tunnelOn = isOn(s["tunnel"])
	p.accountID = strings.TrimSpace(s["account_id"])
	if id := strings.TrimSpace(s["tunnel_id"]); id != "" && id != p.tunnelID {
		p.tunnelID, p.tunnelChecked = id, false
	}
	if tok := cfg.Secret("api_token"); tok != "" && tok != p.token {
		// A new token may see another account: nothing learned with the old
		// one is kept except what the hello's settings give.
		if p.sup != nil {
			p.sup.stop()
			p.sup = nil
		}
		p.token = tok
		p.api = newAPIClient(p.opts.apiBase, tok, p.opts.allowPrivate)
		if p.opts.sleep != nil {
			p.api.sleep = p.opts.sleep
		}
		p.zoneCache, p.cache = nil, cacheEntry{}
		p.signed, p.denySign = false, false
		p.tunnelChecked = false
		if strings.TrimSpace(s["tunnel_id"]) == "" {
			p.tunnelID = ""
		}
	}
	if p.edgeTarget == "" || strings.ContainsAny(p.edgeTarget, " /\\\r\n") {
		return fmt.Errorf("the edge target in hello is not host:port")
	}
	p.syncTunnelProcess()
	return nil
}

// syncTunnelProcess starts cloudflared when the tunnel is on and known, and
// stops it when the tunnel is off. It is called with p.mu held.
func (p *plugin) syncTunnelProcess() {
	switch {
	case !p.tunnelOn || p.api == nil || p.accountID == "" || p.tunnelID == "":
		if p.sup != nil {
			p.sup.stop()
			p.sup = nil
		}
	case p.sup == nil:
		api, account, id, name := p.api, p.accountID, p.tunnelID, p.tunnelName()
		p.sup = newSupervisor(p.opts, func(ctx context.Context) (string, error) {
			// R7: never run the connector of a tunnel that is not ours.
			t, err := api.tunnel(ctx, account, id)
			if err != nil {
				return "", err
			}
			if t.Name != name || t.DeletedAt != nil {
				return "", fmt.Errorf("the stored tunnel is not this connection's tunnel: run connect")
			}
			return api.tunnelToken(ctx, account, id)
		}, p.token)
		p.sup.start()
	}
}

// ownTunnel is R7 for the tunnel: p.tunnelID is acted on only when Cloudflare
// says that tunnel is not deleted and its name is exactly ours. Otherwise the
// stored id is forgotten (and never written to or deleted) and the tunnel is
// looked up by its exact name. It reports whether a tunnel of ours is known.
// force asks Cloudflare again even when the id was checked in this run.
func (p *plugin) ownTunnel(ctx context.Context, force bool) (bool, error) {
	name := p.tunnelName()
	if p.tunnelID != "" && !(p.tunnelChecked && !force) {
		t, err := p.api.tunnel(ctx, p.accountID, p.tunnelID)
		switch {
		case err == nil && t.Name == name && t.DeletedAt == nil:
			p.tunnelChecked = true
			return true, nil
		case err == nil || isStatus(err, 404):
			p.forgetTunnel()
		default:
			return false, err
		}
	}
	if p.tunnelID != "" {
		return true, nil
	}
	ts, err := p.api.tunnels(ctx, p.accountID, url.Values{"name": {name}})
	if err != nil {
		return false, err
	}
	for _, t := range ts { // the filter may match a part of a name
		if t.Name == name && t.DeletedAt == nil {
			p.tunnelID, p.tunnelChecked = t.ID, true
			return true, nil
		}
	}
	return false, nil
}

func (p *plugin) forgetTunnel() {
	p.tunnelID, p.tunnelChecked = "", false
	p.syncTunnelProcess()
}

// tunnelName is ulvo-<server id>-<connection, "/" as "-">.
func (p *plugin) tunnelName() string {
	c := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '-'
	}, strings.ToLower(p.connection))
	return "ulvo-" + p.serverID + "-" + c
}

// say writes one output line through the printable filter, secrets removed.
func (p *plugin) say(out sdk.LineWriter, format string, args ...any) error {
	return out.Line(clean(fmt.Sprintf(format, args...), p.token))
}

func (p *plugin) needAPI() error {
	if p.api == nil {
		return sdk.Errorf(sdk.CodeUnavailable, "this run has no token: use connect with the token again")
	}
	return nil
}

// fail records and returns an error for an action's last line.
func (p *plugin) fail(err error) error {
	p.lastErr = clean(err.Error(), p.token)
	return sdk.Errorf(sdk.CodeFailed, "%s", p.lastErr)
}

// connect: verify the token, list the zones, find the account, make the
// tunnel, list leftovers of other server ids (removing nothing), and answer
// with set.
func (p *plugin) connect(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.needAPI(); err != nil {
		return err
	}
	if err := p.api.verifyToken(ctx, p.accountID); err != nil {
		if isStatus(err, 401) || isStatus(err, 403) {
			return p.fail(fmt.Errorf("the token is not valid: %w", err))
		}
		return p.fail(err)
	}
	_ = p.say(out, "token: valid")
	zones, err := p.api.zones(ctx)
	if err != nil {
		if forbidden(err) {
			return p.fail(fmt.Errorf("the token cannot list zones: it needs the permission %s", permZone))
		}
		return p.fail(err)
	}
	p.zoneCache, p.zoneAt, p.cache = append([]zone{}, zones...), time.Now(), cacheEntry{}
	names := zoneNames(zones)
	_ = p.say(out, "zones: %s", orNone(strings.Join(names, ", ")))
	account, err := p.pickAccount(zones)
	if err != nil {
		return p.fail(err)
	}
	p.accountID = account
	_ = p.say(out, "account: %s", account)
	set := map[string]string{"account_id": account, "zones": joinClipped(names, sdk.MaxSetValue)}
	if p.tunnelOn {
		t, err := p.ensureTunnel(ctx, out)
		if err != nil {
			return p.fail(err)
		}
		p.tunnelID, p.tunnelChecked = t.ID, true
		set["tunnel_id"] = t.ID
		p.syncTunnelProcess()
		p.leftovers(ctx, out, zones)
	}
	p.lastErr = ""
	return sdk.SetResult(out, set)
}

func zoneNames(zones []zone) []string {
	names := make([]string, 0, len(zones))
	for _, z := range zones {
		names = append(names, z.Name)
	}
	sort.Strings(names)
	return names
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// zonesClipMarker ends a zones list that did not fit: the core then never
// believes a host outside the list.
const zonesClipMarker = "..."

// joinClipped joins whole names with commas up to n bytes. A list that does
// not fit ends with the element "..." (still within n bytes).
func joinClipped(names []string, n int) string {
	total := len(names) - 1
	for _, s := range names {
		total += len(s)
	}
	if total <= n {
		return strings.Join(names, ",")
	}
	var b strings.Builder
	for _, s := range names {
		if b.Len()+len(s)+1+len(zonesClipMarker) > n {
			break
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s)
	}
	if b.Len() > 0 {
		b.WriteByte(',')
	}
	b.WriteString(zonesClipMarker)
	return b.String()
}

func (p *plugin) pickAccount(zones []zone) (string, error) {
	if p.accountID != "" {
		return p.accountID, nil
	}
	seen := map[string]bool{}
	for _, z := range zones {
		if z.Account.ID != "" {
			seen[z.Account.ID] = true
		}
	}
	switch len(seen) {
	case 1:
		for id := range seen {
			return id, nil
		}
	case 0:
		return "", fmt.Errorf("the token sees no zone: give it Zone, Zone, Read and Zone, DNS, Edit on the zone")
	}
	return "", fmt.Errorf("the token sees zones of %d accounts: use a token that sees the zones of one account", len(seen))
}

func (p *plugin) ensureTunnel(ctx context.Context, out sdk.LineWriter) (tunnelInfo, error) {
	name := p.tunnelName()
	find := func() (tunnelInfo, bool, error) {
		ts, err := p.api.tunnels(ctx, p.accountID, url.Values{"name": {name}})
		if err != nil {
			return tunnelInfo{}, false, p.permit(err, permTunnel)
		}
		for _, t := range ts {
			if t.Name == name && t.DeletedAt == nil {
				return t, true, nil
			}
		}
		return tunnelInfo{}, false, nil
	}
	if t, ok, err := find(); err != nil || ok {
		if ok {
			_ = p.say(out, "tunnel: %s (%s), found", t.Name, t.ID)
		}
		return t, err
	}
	t, err := p.api.createTunnel(ctx, p.accountID, name)
	if err != nil {
		if isStatus(err, 409) { // made meanwhile
			if t2, ok, ferr := find(); ferr == nil && ok {
				return t2, nil
			}
		}
		return tunnelInfo{}, p.permit(err, permTunnel)
	}
	_ = p.say(out, "tunnel: %s (%s), made", t.Name, t.ID)
	return t, nil
}

// permit adds the missing permission's name to a 403.
func (p *plugin) permit(err error, perm string) error {
	if forbidden(err) {
		return fmt.Errorf("the token lacks the permission %s: %w", perm, err)
	}
	return err
}

const maxLeftoverLines = 20

var tunnelNamePattern = regexp.MustCompile(`^ulvo-[0-9a-f]{32}-`)

// leftovers lists tunnels and records of OTHER server ids as lines. It
// removes nothing: they may belong to a server that still runs.
func (p *plugin) leftovers(ctx context.Context, out sdk.LineWriter, zones []zone) {
	n := 0
	say := func(format string, a ...any) {
		if n++; n <= maxLeftoverLines {
			_ = p.say(out, format, a...)
		}
	}
	if ts, err := p.api.tunnels(ctx, p.accountID, url.Values{}); err == nil {
		for _, t := range ts {
			if tunnelNamePattern.MatchString(t.Name) && !strings.HasPrefix(t.Name, "ulvo-"+p.serverID+"-") {
				say("leftover tunnel of another server id: %s (%s); not removed", t.Name, t.ID)
			}
		}
	}
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		recs, err := p.api.records(ctx, z.ID, url.Values{"type": {"CNAME"}, "comment.startswith": {"ulvo:"}})
		if err != nil {
			continue
		}
		for _, r := range recs {
			if r.Comment != p.tunnelMark() {
				say("leftover record of another server id: %s in %s (%s); not removed", r.Name, z.Name, r.Comment)
			}
		}
	}
	// Rounds 14e, 14g, 14h: objects of another server id (never removed).
	p.leftoverLogins(ctx, say)           // login.go
	p.leftoverEdgeAllow(ctx, zones, say) // edgeallow.go
	p.leftoverBuckets(ctx, say)          // backup_r2.go
	if n > maxLeftoverLines {
		_ = p.say(out, "and %d more leftovers", n-maxLeftoverLines)
	}
}
