package fakecf

// The Access part of the fake (round 14d): the Zero Trust organization,
// identity providers, reusable policies, applications and service tokens in
// memory, a signing key behind /cdn-cgi/access/certs, a helper that signs a
// token for an application, and switches that change or delete an
// application behind the plugin's back. Paths and field names follow
// Cloudflare's API reference (see the plugin's access.go for the pages).

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Permission names of the Access calls, for Deny.
const (
	PermAccessApps   = "access-apps"   // Account, Access: Apps and Policies, Edit
	PermAccessTokens = "access-tokens" // Account, Access: Service Tokens, Edit
	PermAccessOrg    = "access-org"    // Account, Access: Organizations, Identity Providers, and Groups, Edit
)

// accessState is everything of Access. It lives in Fake under f.mu.
type accessState struct {
	org      string // the team's name; "" = no organization
	idps     []map[string]any
	policies []map[string]any
	apps     []map[string]any
	tokens   []map[string]any
	key      *rsa.PrivateKey
	kid      string
	certsErr bool
	certsAut bool // a call of the certs path carried an Authorization header
	guarded  map[string]bool
	violate  []string
}

// FailAccess makes every call to the Access routes answer with the status
// (for example 401, 403, 429 or 502); 0 makes them work again.
func (f *Fake) FailAccess(status int) {
	f.mu.Lock()
	f.accessStatus = status
	f.mu.Unlock()
}

// FailConfigWrite makes the write of a tunnel's configuration answer 500
// (on) or work again (off).
func (f *Fake) FailConfigWrite(on bool) {
	f.mu.Lock()
	f.configPutFail = on
	f.mu.Unlock()
}

// SetAccessOrg makes the account have a Zero Trust organization whose team is
// name (auth domain name+".cloudflareaccess.com"); "" removes it.
func (f *Fake) SetAccessOrg(name string) {
	f.mu.Lock()
	f.acc.org = name
	f.mu.Unlock()
}

// AccessTeam is the organization's auth domain ("" when there is none).
func (f *Fake) AccessTeam() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.team()
}

func (f *Fake) team() string {
	if f.acc.org == "" {
		return ""
	}
	return f.acc.org + ".cloudflareaccess.com"
}

// CertsURL is where the fake answers like https://<team>/cdn-cgi/access/certs.
func (f *Fake) CertsURL() string { return f.Server.URL + "/cdn-cgi/access/certs" }

// CertsSawAuth reports whether a request of the certs path carried an
// Authorization header (the fake answers such a request with 400).
func (f *Fake) CertsSawAuth() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acc.certsAut
}

// SetCertsFail makes the certs path answer 500 (on) or work again (off).
func (f *Fake) SetCertsFail(on bool) {
	f.mu.Lock()
	f.acc.certsErr = on
	f.mu.Unlock()
}

// GuardHost makes the fake record a violation when the host is routed (a
// tunnel configuration with its name, a DNS record of its name) while no
// application has it as its domain, or when an application of that domain is
// deleted while the host is still routed.
func (f *Fake) GuardHost(host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.acc.guarded == nil {
		f.acc.guarded = map[string]bool{}
	}
	f.acc.guarded[strings.ToLower(host)] = true
}

// Violations returns what GuardHost saw.
func (f *Fake) Violations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acc.violate...)
}

// AccessApps returns copies of the applications, sorted by name.
func (f *Fake) AccessApps() []map[string]any { return f.copyAll(&f.acc.apps) }

// AccessPolicies returns copies of the reusable policies, sorted by name.
func (f *Fake) AccessPolicies() []map[string]any { return f.copyAll(&f.acc.policies) }

// AccessTokens returns copies of the service tokens (without the secret).
func (f *Fake) AccessTokens() []map[string]any { return f.copyAll(&f.acc.tokens) }

// AccessIdPs returns copies of the identity providers.
func (f *Fake) AccessIdPs() []map[string]any { return f.copyAll(&f.acc.idps) }

func (f *Fake) copyAll(l *[]map[string]any) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]map[string]any, len(*l))
	for i, m := range *l {
		c := map[string]any{}
		for k, v := range m {
			if k != "client_secret" {
				c[k] = v
			}
		}
		out[i] = c
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"]) })
	return out
}

// DeleteAccessApp deletes the application of that name behind the plugin's
// back. It reports whether there was one.
func (f *Fake) DeleteAccessApp(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, a := range f.acc.apps {
		if a["name"] == name {
			f.acc.apps = append(f.acc.apps[:i], f.acc.apps[i+1:]...)
			return true
		}
	}
	return false
}

// EditAccessApp changes the application of that name in place (a domain
// edited in the dashboard, a policy added). It reports whether there was one.
func (f *Fake) EditAccessApp(name string, change func(app map[string]any)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.acc.apps {
		if a["name"] == name {
			change(a)
			return true
		}
	}
	return false
}

// EditAccessPolicy changes the reusable policy of that name in place.
func (f *Fake) EditAccessPolicy(name string, change func(p map[string]any)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.acc.policies {
		if p["name"] == name {
			change(p)
			return true
		}
	}
	return false
}

// AppAud is the AUD tag of the application of that name ("" when none).
func (f *Fake) AppAud(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.acc.apps {
		if a["name"] == name {
			s, _ := a["aud"].(string)
			return s
		}
	}
	return ""
}

// accessKey makes the signing key on first use (called with the mutex held).
func (f *Fake) accessKey() *rsa.PrivateKey {
	if f.acc.key == nil {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		f.acc.key, f.acc.kid = k, "fakekid"+hex.EncodeToString(k.N.Bytes()[:4])
	}
	return f.acc.key
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// SignAccessToken signs a token as Access would for a person of the
// application with that AUD: RS256, iss https://<team>, type app, valid for
// ttl (a negative ttl makes an expired one).
func (f *Fake) SignAccessToken(aud, email string, ttl time.Duration) string {
	return f.SignAccessClaims(map[string]any{"aud": []string{aud}, "email": email, "type": "app"}, ttl)
}

// SignAccessClaims signs the claims, adding iss, iat, nbf and exp when they
// are not there.
func (f *Fake) SignAccessClaims(claims map[string]any, ttl time.Duration) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := f.accessKey()
	now := time.Now()
	c := map[string]any{"iss": "https://" + f.team(), "iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(ttl).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": f.acc.kid, "typ": "JWT"})
	pl, _ := json.Marshal(c)
	signing := b64(hdr) + "." + b64(pl)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + b64(sig)
}

// certs answers GET /cdn-cgi/access/certs (public, called with the mutex
// held). A request that carries an Authorization header is refused: the
// plugin must never send its API token to the team's host.
func (f *Fake) certs(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		f.acc.certsAut = true
		http.Error(w, "no credential is wanted here", http.StatusBadRequest)
		return
	}
	if f.acc.certsErr {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	k := f.accessKey()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kid": f.acc.kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
		}},
		"public_cert":  map[string]string{"kid": f.acc.kid},
		"public_certs": []map[string]string{{"kid": f.acc.kid}},
	})
}

// access serves /accounts/<id>/access/... (called with the mutex held).
// parts[0] is "accounts", parts[2] is "access".
func (f *Fake) access(w http.ResponseWriter, r *http.Request, parts []string, body string) {
	if len(parts) < 4 {
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
		return
	}
	res := parts[3]
	perm := PermAccessApps
	switch res {
	case "organizations", "identity_providers":
		perm = PermAccessOrg
	case "service_tokens":
		perm = PermAccessTokens
	}
	if f.denied[perm] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	if f.accessStatus != 0 {
		reply(w, f.accessStatus, nil, nil, apiErr{1000, "the Access service answers with a fault"})
		return
	}
	id := ""
	if len(parts) > 4 {
		id = parts[4]
	}
	// Round 14e (login.go): what the login needs beyond the console's
	// collections, such as revoking an application's sessions.
	if f.accessLogin(w, r, parts, body) {
		return
	}
	switch res {
	case "organizations":
		if r.Method != "GET" || id != "" {
			break
		}
		if f.acc.org == "" {
			reply(w, 400, nil, nil, apiErr{12130, "access.api.error.not_enabled: Access is not enabled"})
			return
		}
		reply(w, 200, map[string]any{"name": "Fake organization", "auth_domain": f.team()}, nil)
		return
	case "identity_providers":
		f.collection(w, r, &f.acc.idps, id, body, "idp", func(in map[string]any) string {
			if s, _ := in["type"].(string); s == "" {
				return "type is required"
			}
			return ""
		})
		return
	case "policies":
		f.collection(w, r, &f.acc.policies, id, body, "pol", f.checkPolicy)
		return
	case "apps":
		f.collection(w, r, &f.acc.apps, id, body, "app", f.checkApp)
		return
	case "service_tokens":
		f.collection(w, r, &f.acc.tokens, id, body, "tok", func(in map[string]any) string {
			if s, _ := in["duration"].(string); s != "" && s != "forever" && !strings.HasSuffix(s, "h") && !strings.HasSuffix(s, "m") {
				return "duration is not a duration"
			}
			return ""
		})
		return
	}
	reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
}

func (f *Fake) checkPolicy(in map[string]any) string {
	switch in["decision"] {
	case "allow", "deny", "non_identity", "bypass":
	default:
		return "decision is not allow, deny, non_identity or bypass"
	}
	if inc, _ := in["include"].([]any); len(inc) == 0 {
		return "include must not be empty"
	}
	return ""
}

func (f *Fake) checkApp(in map[string]any) string {
	if in["type"] != "self_hosted" {
		return "type must be self_hosted"
	}
	if d, _ := in["domain"].(string); d == "" {
		return "domain is required"
	}
	for _, p := range anyList(in["policies"]) {
		ref, _ := p.(map[string]any)
		if f.byID(f.acc.policies, fmt.Sprint(ref["id"])) == nil {
			return "a policy of the application does not exist"
		}
	}
	return ""
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func (f *Fake) byID(l []map[string]any, id string) map[string]any {
	for _, m := range l {
		if m["id"] == id {
			return m
		}
	}
	return nil
}

// collection is the list, create, read, replace and delete of one kind.
func (f *Fake) collection(w http.ResponseWriter, r *http.Request, l *[]map[string]any, id, body, prefix string, check func(map[string]any) string) {
	if id == "" && r.Method == "GET" {
		q := r.URL.Query()
		out := make([]map[string]any, 0, len(*l))
		for _, m := range *l {
			if n := q.Get("name"); n != "" && m["name"] != n {
				continue
			}
			out = append(out, f.render(m, prefix))
		}
		from, to, info := page(q, len(out))
		reply(w, 200, out[from:to], info)
		return
	}
	if id == "" && r.Method == "POST" {
		in, msg := parseBody(body, prefix)
		if msg == "" {
			msg = check(in)
		}
		if msg != "" {
			reply(w, 400, nil, nil, apiErr{12130, msg})
			return
		}
		in["id"] = f.id(prefix)
		switch prefix {
		case "app":
			in["aud"] = hex.EncodeToString(randBytes(16)) + hex.EncodeToString(randBytes(16))
		case "tok":
			in["client_id"] = hex.EncodeToString(randBytes(16)) + ".access"
			secret := hex.EncodeToString(randBytes(32))
			in["client_secret"] = secret
			*l = append(*l, in)
			out := f.render(in, prefix)
			out["client_secret"] = secret // shown once, here only
			reply(w, 200, out, nil)
			return
		}
		*l = append(*l, in)
		reply(w, 200, f.render(in, prefix), nil)
		return
	}
	var cur map[string]any
	idx := -1
	for i, m := range *l {
		if m["id"] == id {
			cur, idx = m, i
		}
	}
	if cur == nil {
		reply(w, 404, nil, nil, apiErr{12130, "not found"})
		return
	}
	switch r.Method {
	case "GET":
		reply(w, 200, f.render(cur, prefix), nil)
	case "PUT":
		in, msg := parseBody(body, prefix)
		if msg == "" {
			msg = check(in)
		}
		if msg != "" {
			reply(w, 400, nil, nil, apiErr{12130, msg})
			return
		}
		in["id"] = id
		if v, ok := cur["aud"]; ok {
			in["aud"] = v
		}
		(*l)[idx] = in
		reply(w, 200, f.render(in, prefix), nil)
	case "DELETE":
		if prefix == "app" {
			f.guardDelete(cur)
		}
		*l = append((*l)[:idx], (*l)[idx+1:]...)
		reply(w, 200, map[string]any{"id": id}, nil)
	default:
		reply(w, 405, nil, nil, apiErr{7003, "method not allowed"})
	}
}

func parseBody(body, prefix string) (map[string]any, string) {
	var in map[string]any
	if json.Unmarshal([]byte(body), &in) != nil || in == nil {
		return nil, "invalid request"
	}
	if n, _ := in["name"].(string); n == "" {
		return nil, "name is required"
	}
	return in, ""
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// render is what the API shows: an application's policies come as objects.
func (f *Fake) render(m map[string]any, prefix string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if k == "client_secret" {
			continue
		}
		out[k] = v
	}
	if prefix == "app" {
		var pols []any
		for _, p := range anyList(m["policies"]) {
			ref, _ := p.(map[string]any)
			pm := f.byID(f.acc.policies, fmt.Sprint(ref["id"]))
			if pm == nil {
				continue
			}
			pols = append(pols, map[string]any{"id": pm["id"], "name": pm["name"], "decision": pm["decision"],
				"precedence": ref["precedence"], "reusable": true})
		}
		out["policies"] = pols
	}
	return out
}

// guardRoute is called with the mutex held when a tunnel configuration or a
// DNS record names host.
func (f *Fake) guardRoute(host, what string) {
	host = strings.ToLower(host)
	if !f.acc.guarded[host] {
		return
	}
	for _, a := range f.acc.apps {
		if strings.EqualFold(fmt.Sprint(a["domain"]), host) {
			return
		}
	}
	f.acc.violate = append(f.acc.violate, what+" for "+host+" while no application has that domain")
}

func (f *Fake) guardDelete(app map[string]any) {
	host := strings.ToLower(fmt.Sprint(app["domain"]))
	if !f.acc.guarded[host] {
		return
	}
	for _, t := range f.tunnels {
		if t.Deleted {
			continue
		}
		for _, r := range anyList(t.Config["ingress"]) {
			if m, _ := r.(map[string]any); m != nil && strings.EqualFold(fmt.Sprint(m["hostname"]), host) {
				f.acc.violate = append(f.acc.violate, "application of "+host+" deleted while its route is in the tunnel")
			}
		}
	}
	for _, rec := range f.records {
		if strings.EqualFold(rec.Name, host) {
			f.acc.violate = append(f.acc.violate, "application of "+host+" deleted while its DNS record exists")
		}
	}
}
