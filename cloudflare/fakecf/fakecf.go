// Package fakecf is a fake Cloudflare API: just enough of the v4 API for the
// Cloudflare provider plugin (token verify, zones, tunnels with their
// configuration and connections, DNS records of every type with comments,
// several TXT records of one name, a zone's SSL/TLS mode, and the Origin CA's
// POST /certificates, which signs with a throw-away CA) and a few faults that
// the real one shows: 429, code 1022 on a tunnel with connections, 9109 on a
// missing permission. It is a package so that other tests (the round's
// proof) can import it. It never talks to the network beyond its own
// listener.
package fakecf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Zone is a zone the token can see.
type Zone struct {
	ID        string
	Name      string
	AccountID string
}

// Record is a DNS record.
type Record struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
	TTL     int    `json:"ttl"`
	ZoneID  string `json:"-"`
}

// Tunnel is a tunnel with its configuration.
type Tunnel struct {
	ID          string
	AccountID   string
	Name        string
	ConfigSrc   string
	Connections int            // live connections; a delete needs 0
	Config      map[string]any // the "config" object of the configuration
	Version     int
	Deleted     bool
}

// Call is one request the fake received. The Authorization header is not
// kept.
type Call struct {
	Method string
	Path   string
	Query  string
	Body   string
}

// Fake is the fake API. Fields under the mutex are changed through methods.
type Fake struct {
	Server *httptest.Server
	// Token is the one bearer token that is accepted.
	Token string

	mu      sync.Mutex
	zones   []Zone
	records map[string]*Record // by id
	tunnels map[string]*Tunnel
	calls   []Call
	seq     int
	denied  map[string]bool // permission name -> denied (403, code 10000)
	// purgeDenied401 is the error code of a denied purge that answers 401.
	purgeDenied401 int
	// Throttle429 is how many of the next calls answer 429 (Retry-After: 0).
	throttle429 int
	// fail1022 is how many deletes of a tunnel answer 1022 even without
	// connections.
	fail1022 int
	// Fail9109 makes every call to a zone's settings answer 9109 (a token
	// without Zone Settings, Read).
	Fail9109 bool
	hang     atomic.Bool       // calls block until the client gives up
	echoFail atomic.Bool       // every call answers 500 and repeats the token
	sslMode  map[string]string // zone id -> off, flexible, full, strict; default strict
	ca       *x509.Certificate
	caKey    *ecdsa.PrivateKey
	issued   []Issued
	// down1070 makes every tunnel call answer 1070 (the tunnel API's outage).
	down1070 bool
	// ips is what GET /ips answers; ipsFail makes it answer 500.
	ipsV4, ipsV6 []string
	ipsFail      bool
	ipsAuth      bool        // a call of /ips carried an Authorization header
	acc          accessState // Access (access.go)
	// accessStatus and configPutFail are the faults of access.go.
	accessStatus  int
	configPutFail bool
	// Rounds 14e to 14h: each round's state, in its own file (login.go,
	// purge.go, rulesets_edgeallow.go, r2.go).
	login     loginState
	purges    purgeState
	rulesets  rulesetState
	r2buckets r2State
	// Redirect makes every call answer 302 to this address.
	Redirect string
	// ServerAddr is the address Server listens on (127.0.0.1:port).
}

// Permission names for Deny.
const (
	PermDNS    = "dns"    // zone DNS edit
	PermTunnel = "tunnel" // account Cloudflare Tunnel edit
	PermSSL    = "ssl"    // SSL and Certificates edit (POST /certificates)
	// PermSettings is Zone Settings read (a plain 403 on a zone's settings;
	// Fail9109 is the same lack with the real code).
	PermSettings = "settings"
)

// Issued is a certificate the fake signed.
type Issued struct {
	Hostnames []string
	Validity  int // the requested validity in days
	Request   string
	CertPEM   string
}

// New starts a fake accepting token. Close it with Close.
func New(token string) *Fake {
	f := &Fake{
		Token: token, records: map[string]*Record{}, tunnels: map[string]*Tunnel{},
		denied: map[string]bool{}, sslMode: map[string]string{},
		ipsV4: []string{"198.51.100.0/24"}, ipsV6: []string{"2606:4700::/32"},
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Close stops the fake.
func (f *Fake) Close() { f.Server.Close() }

// URL is the base URL of the API (the real one is
// https://api.cloudflare.com/client/v4).
func (f *Fake) URL() string { return f.Server.URL + "/client/v4" }

// AddZone adds a zone of an account.
func (f *Fake) AddZone(name, account string) Zone {
	f.mu.Lock()
	defer f.mu.Unlock()
	z := Zone{ID: f.id("zone"), Name: name, AccountID: account}
	f.zones = append(f.zones, z)
	return z
}

// SetToken changes the one bearer token that is accepted (a new token of the
// same or another account).
func (f *Fake) SetToken(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Token = token
}

// DenyPurgeAs401 makes a denied cache purge answer HTTP 401 with the given
// Cloudflare error code, as the real API does (0: no change, 403).
func (f *Fake) DenyPurgeAs401(code int) {
	f.mu.Lock()
	f.purgeDenied401 = code
	f.mu.Unlock()
}

// Deny makes the calls that need the permission answer 403.
func (f *Fake) Deny(perm string, on bool) {
	f.mu.Lock()
	f.denied[perm] = on
	f.mu.Unlock()
}

// Throttle makes the next n calls answer 429.
func (f *Fake) Throttle(n int) {
	f.mu.Lock()
	f.throttle429 = n
	f.mu.Unlock()
}

// Fail1022 makes the next n tunnel deletes answer 1022 even when no
// connection is live (Cloudflare does this shortly after a stop).
func (f *Fake) Fail1022(n int) {
	f.mu.Lock()
	f.fail1022 = n
	f.mu.Unlock()
}

// TunnelOutage makes every tunnel call answer code 1070.
func (f *Fake) TunnelOutage(on bool) {
	f.mu.Lock()
	f.down1070 = on
	f.mu.Unlock()
}

// SetConnections sets the live connections of a tunnel (what cloudflared
// would hold).
func (f *Fake) SetConnections(tunnelID string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := f.tunnels[tunnelID]; t != nil {
		t.Connections = n
	}
}

// AddRecord adds a record to a zone and returns it (a foreign one, or one
// made by hand for a test).
func (f *Fake) AddRecord(zoneName string, r Record) Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		if z.Name == zoneName {
			r.ID = f.id("rec")
			r.ZoneID = z.ID
			if r.TTL == 0 {
				r.TTL = 1
			}
			c := r
			f.records[r.ID] = &c
			return r
		}
	}
	panic("fakecf: no zone " + zoneName)
}

// Patch changes a record in place (a user turning the cloud grey in the
// dashboard, a content changed by hand). It reports whether the record exists.
func (f *Fake) Patch(id string, change func(*Record)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.records[id]
	if r == nil {
		return false
	}
	change(r)
	return true
}

// AddTunnel adds a tunnel (another server's leftover, for example).
func (f *Fake) AddTunnel(account, name string) Tunnel {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &Tunnel{ID: f.id("tun"), AccountID: account, Name: name, ConfigSrc: "cloudflare", Config: map[string]any{}}
	f.tunnels[t.ID] = t
	return *t
}

// Records returns the records of a zone, sorted by name and type.
func (f *Fake) Records(zoneName string) []Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Record
	for _, z := range f.zones {
		if z.Name != zoneName {
			continue
		}
		for _, r := range f.records {
			if r.ZoneID == z.ID {
				out = append(out, *r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// SetSSLMode sets a zone's SSL/TLS mode: off, flexible, full or strict.
func (f *Fake) SetSSLMode(zoneName, mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		if z.Name == zoneName {
			f.sslMode[z.ID] = mode
			return
		}
	}
	panic("fakecf: no zone " + zoneName)
}

// Hang makes every call block until the client's context is done.
func (f *Fake) Hang(on bool) { f.hang.Store(on) }

// EchoToken makes every call answer 500 with a message that repeats the
// accepted token, as a careless real API could.
func (f *Fake) EchoToken(on bool) { f.echoFail.Store(on) }

// SetFail9109 turns the 9109 fault of the zone settings on or off.
func (f *Fake) SetFail9109(on bool) {
	f.mu.Lock()
	f.Fail9109 = on
	f.mu.Unlock()
}

// SetIPs sets the address ranges that GET /ips answers (nil and nil: none).
func (f *Fake) SetIPs(v4, v6 []string) {
	f.mu.Lock()
	f.ipsV4, f.ipsV6 = append([]string(nil), v4...), append([]string(nil), v6...)
	f.mu.Unlock()
}

// SetIPsFail makes GET /ips answer 500 (on) or work again (off).
func (f *Fake) SetIPsFail(on bool) {
	f.mu.Lock()
	f.ipsFail = on
	f.mu.Unlock()
}

// IPsSawAuth reports whether any call of /ips carried an Authorization header.
func (f *Fake) IPsSawAuth() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ipsAuth
}

// Issued returns the certificates signed so far.
func (f *Fake) Issued() []Issued {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Issued(nil), f.issued...)
}

// CAPEM is the throw-away CA's certificate that signs what POST /certificates
// returns.
func (f *Fake) CAPEM() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.makeCA()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.ca.Raw}))
}

// makeCA is called with the mutex held.
func (f *Fake) makeCA() {
	if f.ca != nil {
		return
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakecf throw-away origin CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	f.ca, _ = x509.ParseCertificate(der)
	f.caKey = key
}

// Tunnels returns the tunnels that are not deleted, sorted by name.
func (f *Fake) Tunnels() []Tunnel {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Tunnel
	for _, t := range f.tunnels {
		if !t.Deleted {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Ingress returns the ingress rules of a tunnel's configuration.
func (f *Fake) Ingress(tunnelID string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.tunnels[tunnelID]
	if t == nil {
		return nil
	}
	var out []map[string]any
	if l, ok := t.Config["ingress"].([]any); ok {
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// SetIngress replaces the ingress rules of a tunnel (a rule made by hand in
// the dashboard).
func (f *Fake) SetIngress(tunnelID string, rules []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := make([]any, len(rules))
	for i, r := range rules {
		l[i] = r
	}
	if t := f.tunnels[tunnelID]; t != nil {
		t.Config["ingress"] = l
	}
}

// Calls returns every request received so far.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

// CallCount is len(Calls()).
func (f *Fake) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// ResetCalls forgets the calls.
func (f *Fake) ResetCalls() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *Fake) id(prefix string) string {
	f.seq++
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s%04d%s", prefix, f.seq, hex.EncodeToString(b))
}

type apiErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func reply(w http.ResponseWriter, status int, result any, info map[string]any, errs ...apiErr) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"success": len(errs) == 0, "errors": errs, "messages": []string{}, "result": result}
	if errs == nil {
		body["errors"] = []apiErr{}
	}
	if info != nil {
		body["result_info"] = info
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		body = string(b)
	}
	if f.hang.Load() {
		<-r.Context().Done()
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, Call{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body})
	if f.Redirect != "" {
		http.Redirect(w, r, f.Redirect, http.StatusFound)
		return
	}
	if f.throttle429 > 0 {
		f.throttle429--
		w.Header().Set("Retry-After", "0")
		reply(w, 429, nil, nil, apiErr{971, "Too many requests"})
		return
	}
	if f.echoFail.Load() {
		reply(w, 500, nil, nil, apiErr{1000, "rejected the credential " + f.Token})
		return
	}
	if r.URL.Path == "/cdn-cgi/access/certs" && r.Method == "GET" {
		f.certs(w, r)
		return
	}
	if r.URL.Path == "/client/v4/ips" && r.Method == "GET" {
		// Public, like the real one: no Bearer check.
		if r.Header.Get("Authorization") != "" {
			f.ipsAuth = true
		}
		if f.ipsFail {
			reply(w, 500, nil, nil, apiErr{1000, "the list is not available"})
			return
		}
		reply(w, 200, map[string]any{"ipv4_cidrs": f.ipsV4, "ipv6_cidrs": f.ipsV6, "etag": "fake"}, nil)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.Token {
		reply(w, 401, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	q := r.URL.Query()
	switch {
	case path == "/user/tokens/verify":
		reply(w, 200, map[string]any{"id": f.tokenID(), "status": "active"}, nil) // tokenID: r2.go
	case len(parts) == 3 && parts[0] == "zones" && parts[2] == "purge_cache":
		f.purgeCache(w, r, parts, body) // round 14f (purge.go)
	case len(parts) >= 3 && parts[0] == "zones" && parts[2] == "rulesets":
		f.zoneRulesets(w, r, parts, q, body) // round 14g (rulesets_edgeallow.go)
	case len(parts) >= 4 && parts[0] == "accounts" && parts[2] == "r2" && parts[3] == "buckets":
		f.r2Buckets(w, r, parts, q, body) // round 14h (r2.go)
	case path == "/zones" && r.Method == "GET":
		f.listZones(w, q)
	case len(parts) >= 3 && parts[0] == "zones" && parts[2] == "dns_records":
		f.dns(w, r, parts, q, body)
	case len(parts) == 4 && parts[0] == "zones" && parts[2] == "settings" && parts[3] == "ssl" && r.Method == "GET":
		f.zoneSSL(w, parts[1])
	case path == "/certificates" && r.Method == "POST":
		f.signCertificate(w, body)
	case len(parts) >= 3 && parts[0] == "accounts" && parts[2] == "access":
		f.access(w, r, parts, body)
	case len(parts) >= 3 && parts[0] == "accounts" && parts[2] == "cfd_tunnel":
		f.tunnel(w, r, parts, q, body)
	default:
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
	}
}

func page(q url.Values, n int) (from, to int, info map[string]any) {
	per, _ := strconv.Atoi(q.Get("per_page"))
	if per <= 0 {
		per = 20
	}
	pg, _ := strconv.Atoi(q.Get("page"))
	if pg <= 0 {
		pg = 1
	}
	from = min((pg-1)*per, n)
	to = min(from+per, n)
	total := (n + per - 1) / per
	return from, to, map[string]any{"page": pg, "per_page": per, "count": to - from, "total_count": n, "total_pages": max(total, 1)}
}

func (f *Fake) listZones(w http.ResponseWriter, q url.Values) {
	out := []map[string]any{}
	for _, z := range f.zones {
		if n := q.Get("name"); n != "" && n != z.Name {
			continue
		}
		out = append(out, map[string]any{"id": z.ID, "name": z.Name, "account": map[string]any{"id": z.AccountID, "name": "acct"}})
	}
	from, to, info := page(q, len(out))
	reply(w, 200, out[from:to], info)
}

func (f *Fake) zoneByID(id string) *Zone {
	for i := range f.zones {
		if f.zones[i].ID == id {
			return &f.zones[i]
		}
	}
	return nil
}

func (f *Fake) dns(w http.ResponseWriter, r *http.Request, parts []string, q url.Values, body string) {
	z := f.zoneByID(parts[1])
	if z == nil {
		reply(w, 404, nil, nil, apiErr{7003, "zone not found"})
		return
	}
	if f.denied[PermDNS] || f.denied[PermDNS+":"+z.Name] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	if len(parts) == 3 && r.Method == "GET" {
		var out []Record
		for _, rec := range f.records {
			if rec.ZoneID != z.ID {
				continue
			}
			if v := q.Get("name"); v != "" && !strings.EqualFold(v, rec.Name) {
				continue
			}
			if v := q.Get("type"); v != "" && v != rec.Type {
				continue
			}
			if v := q.Get("content"); v != "" && v != rec.Content {
				continue
			}
			if v := q.Get("comment.startswith"); v != "" && !strings.HasPrefix(rec.Comment, v) {
				continue
			}
			out = append(out, *rec)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		from, to, info := page(q, len(out))
		reply(w, 200, out[from:to], info)
		return
	}
	if len(parts) == 3 && r.Method == "POST" {
		var in Record
		if json.Unmarshal([]byte(body), &in) != nil || in.Name == "" || in.Type == "" {
			reply(w, 400, nil, nil, apiErr{9005, "Content for A record is invalid."})
			return
		}
		for _, rec := range f.records {
			if rec.ZoneID != z.ID || !strings.EqualFold(rec.Name, in.Name) {
				continue
			}
			if rec.Type == in.Type && rec.Content == in.Content {
				reply(w, 400, nil, nil, apiErr{81058, "An identical record already exists."})
				return
			}
			// Like the real API: a CNAME excludes A, AAAA and CNAME of the name;
			// A records of different content, and TXT records, may sit together.
			addr := func(t string) bool { return t == "A" || t == "AAAA" || t == "CNAME" }
			if addr(rec.Type) && addr(in.Type) && (rec.Type == "CNAME" || in.Type == "CNAME") {
				reply(w, 400, nil, nil, apiErr{81053, "An A, AAAA, or CNAME record with that host already exists."})
				return
			}
		}
		f.guardRoute(in.Name, "DNS record")
		in.ID, in.ZoneID = f.id("rec"), z.ID
		if in.TTL == 0 {
			in.TTL = 1
		}
		c := in
		f.records[c.ID] = &c
		reply(w, 200, c, nil)
		return
	}
	if len(parts) == 4 {
		rec := f.records[parts[3]]
		if rec == nil || rec.ZoneID != z.ID {
			reply(w, 404, nil, nil, apiErr{81044, "Record does not exist."})
			return
		}
		switch r.Method {
		case "DELETE":
			delete(f.records, rec.ID)
			reply(w, 200, map[string]any{"id": rec.ID}, nil)
		case "PATCH":
			var in map[string]any
			_ = json.Unmarshal([]byte(body), &in)
			if v, ok := in["proxied"].(bool); ok {
				rec.Proxied = v
			}
			if v, ok := in["comment"].(string); ok {
				rec.Comment = v
			}
			if v, ok := in["content"].(string); ok {
				rec.Content = v
			}
			reply(w, 200, *rec, nil)
		default:
			reply(w, 405, nil, nil, apiErr{7003, "method not allowed"})
		}
		return
	}
	reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
}

func tunnelJSON(t *Tunnel) map[string]any {
	status := "inactive"
	if t.Connections > 0 {
		status = "healthy"
	}
	return map[string]any{"id": t.ID, "name": t.Name, "status": status, "config_src": t.ConfigSrc, "account_tag": t.AccountID}
}

func (f *Fake) tunnel(w http.ResponseWriter, r *http.Request, parts []string, q url.Values, body string) {
	acct := parts[1]
	if f.denied[PermTunnel] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	if f.down1070 {
		reply(w, 500, nil, nil, apiErr{1070, "Tunnel service is unavailable"})
		return
	}
	if len(parts) == 3 && r.Method == "GET" {
		var out []map[string]any
		for _, t := range f.tunnels {
			if t.AccountID != acct || t.Deleted {
				continue
			}
			if n := q.Get("name"); n != "" && !strings.Contains(t.Name, n) { // like the real filter, it may match a part
				continue
			}
			out = append(out, tunnelJSON(t))
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
		from, to, info := page(q, len(out))
		reply(w, 200, out[from:to], info)
		return
	}
	if len(parts) == 3 && r.Method == "POST" {
		var in struct {
			Name      string `json:"name"`
			ConfigSrc string `json:"config_src"`
		}
		if json.Unmarshal([]byte(body), &in) != nil || in.Name == "" {
			reply(w, 400, nil, nil, apiErr{1001, "Invalid request"})
			return
		}
		for _, t := range f.tunnels {
			if t.AccountID == acct && !t.Deleted && t.Name == in.Name {
				reply(w, 409, nil, nil, apiErr{1013, "A tunnel with that name already exists"})
				return
			}
		}
		t := &Tunnel{ID: f.id("tun"), AccountID: acct, Name: in.Name, ConfigSrc: in.ConfigSrc, Config: map[string]any{}}
		f.tunnels[t.ID] = t
		reply(w, 200, tunnelJSON(t), nil)
		return
	}
	if len(parts) < 4 {
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
		return
	}
	t := f.tunnels[parts[3]]
	if t == nil || t.Deleted || t.AccountID != acct {
		reply(w, 404, nil, nil, apiErr{1003, "Tunnel not found"})
		return
	}
	sub := ""
	if len(parts) > 4 {
		sub = parts[4]
	}
	switch {
	case sub == "" && r.Method == "GET":
		reply(w, 200, tunnelJSON(t), nil)
	case sub == "" && r.Method == "DELETE":
		if t.Connections > 0 || f.fail1022 > 0 {
			if f.fail1022 > 0 {
				f.fail1022--
			}
			reply(w, 400, nil, nil, apiErr{1022, "Cannot delete tunnel because it has active connections."})
			return
		}
		t.Deleted = true
		reply(w, 200, tunnelJSON(t), nil)
	case sub == "token" && r.Method == "GET":
		reply(w, 200, "fake-tunnel-token-"+t.ID, nil)
	case sub == "connections" && r.Method == "DELETE":
		t.Connections = 0
		reply(w, 200, nil, nil)
	case sub == "connections" && r.Method == "GET":
		reply(w, 200, []any{}, nil)
	case sub == "configurations" && r.Method == "GET":
		reply(w, 200, map[string]any{"tunnel_id": t.ID, "version": t.Version, "config": t.Config, "source": "cloudflare"}, nil)
	case sub == "configurations" && r.Method == "PUT" && f.configPutFail:
		reply(w, 500, nil, nil, apiErr{1000, "the configuration could not be written"})
	case sub == "configurations" && r.Method == "PUT":
		var in struct {
			Config map[string]any `json:"config"`
		}
		if json.Unmarshal([]byte(body), &in) != nil || in.Config == nil {
			reply(w, 400, nil, nil, apiErr{1015, "Invalid configuration"})
			return
		}
		l, _ := in.Config["ingress"].([]any)
		if len(l) == 0 {
			reply(w, 400, nil, nil, apiErr{1015, "Invalid configuration: ingress is empty"})
			return
		}
		if last, _ := l[len(l)-1].(map[string]any); last == nil || last["hostname"] != nil {
			reply(w, 400, nil, nil, apiErr{1015, "The last ingress rule must be a catch-all"})
			return
		}
		for _, x := range l {
			if m, _ := x.(map[string]any); m != nil && m["hostname"] != nil {
				f.guardRoute(fmt.Sprint(m["hostname"]), "route")
			}
		}
		t.Config = in.Config
		t.Version++
		reply(w, 200, map[string]any{"tunnel_id": t.ID, "version": t.Version, "config": t.Config}, nil)
	default:
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
	}
}

func (f *Fake) zoneSSL(w http.ResponseWriter, zoneID string) {
	if f.zoneByID(zoneID) == nil {
		reply(w, 404, nil, nil, apiErr{7003, "zone not found"})
		return
	}
	if f.Fail9109 {
		reply(w, 403, nil, nil, apiErr{9109, "Invalid access token"})
		return
	}
	if f.denied[PermSettings] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	mode := f.sslMode[zoneID]
	if mode == "" {
		mode = "strict"
	}
	reply(w, 200, map[string]any{"id": "ssl", "value": mode, "editable": true}, nil)
}

// signCertificate is the Origin CA: a certificate for the request's key and
// the asked host names, signed with the throw-away CA.
func (f *Fake) signCertificate(w http.ResponseWriter, body string) {
	if f.denied[PermSSL] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	var in struct {
		Hostnames []string `json:"hostnames"`
		Validity  int      `json:"requested_validity"`
		Type      string   `json:"request_type"`
		CSR       string   `json:"csr"`
	}
	if json.Unmarshal([]byte(body), &in) != nil || len(in.Hostnames) == 0 || in.Type != "origin-ecc" || in.Validity <= 0 {
		reply(w, 400, nil, nil, apiErr{1001, "Invalid request"})
		return
	}
	blk, _ := pem.Decode([]byte(in.CSR))
	if blk == nil {
		reply(w, 400, nil, nil, apiErr{1004, "Unable to parse the certificate request"})
		return
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		reply(w, 400, nil, nil, apiErr{1004, "Unable to parse the certificate request"})
		return
	}
	f.makeCA()
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: in.Hostnames[0]},
		DNSNames: in.Hostnames, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, in.Validity),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, f.ca, csr.PublicKey, f.caKey)
	if err != nil {
		reply(w, 500, nil, nil, apiErr{1000, "signing failed"})
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f.issued = append(f.issued, Issued{Hostnames: in.Hostnames, Validity: in.Validity, Request: in.CSR, CertPEM: certPEM})
	reply(w, 200, map[string]any{
		"id": f.id("cert"), "certificate": certPEM, "hostnames": in.Hostnames, "request_type": in.Type,
		"requested_validity": in.Validity, "expires_on": tpl.NotAfter.UTC().Format("2006-01-02 15:04:05 +0000 UTC"),
	}, nil)
}
