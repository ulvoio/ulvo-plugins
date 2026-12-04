package pathrule

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// VectorsSHA256 is the SHA-256 of testdata/rules15f.json (the same file, byte
// for byte, in the core and in the plugins repository, and the same constant).
// A test in each repository holds the file to it.
const VectorsSHA256 = "42e24dabc1f882e1be8b805e97e9e22c98c83517713a1893d744069c3f3b6f32"

// VectorsVersion is the version of the vectors file's format.
const VectorsVersion = 3

// The groups of requests, one per conformance case.
var VectorGroups = []string{
	"rules_features_hello", "rules_clean_path_guarded", "rules_clean_path_unguarded",
	"rules_exact_and_prefix", "rules_exact_host_no_wildcard", "rules_host_spellings",
	"rules_rewrite", "rules_redirect", "rules_response_headers", "rules_addresses",
	"rules_order", "rules_limits", "rules_failure_modes", "rules_refuse_vectors",
	// Round 15f-2.
	"rules2_password", "rules2_password_lock", "rules2_password_inherited",
	"rules2_cache_private", "rules2_strip_basic", "rules2_rate_border",
	"rules2_in_flight", "rules2_long_timeout", "rules2_cookie_flags",
	"rules2_request_headers", "rules2_order", "rules2_guarded_limits",
	// Round 15f-3.
	"rules3_case",
}

// GroupSkipReason says why the core cannot run the requests of a group yet:
// "" for a group it runs (round 15f-1), else the reason, which a runner prints
// when it skips the group. The round's join turns each one off as the track
// that builds it merges.
func GroupSkipReason(group string) string {
	switch {
	case strings.HasPrefix(group, "rules2_"):
		return "round 15f-2: run by the rules2_ cases of the proxy suite, not by the rules_ ones"
	case strings.HasPrefix(group, "rules3_"):
		return "round 15f-3: run by the tester's own test in the core and by the rules3 cases of the proxy suite, not by the rules_ ones"
	case group == "rules_failure_modes" || group == "rules_refuse_vectors" || group == "rules_features_hello":
		return "needs a real proxy"
	}
	return ""
}

// The peers a request may come from: the runner binds that local address.
var VectorPeers = []string{"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"}

// Vectors is the shared test file: pure functions are checked by [Vectors.Run];
// tables and requests are run against a real proxy and against the core's
// tester by the runners of those.
type Vectors struct {
	Version               int                    `json:"version"`
	ClosedResponseHeaders []string               `json:"closed_response_headers"`
	Clean                 []CleanVector          `json:"clean"`
	Hosts                 []HostVector           `json:"hosts"`
	Encode                []EncodeVector         `json:"encode"`
	Locations             []LocationVector       `json:"locations"`
	Accept                []FieldsVector         `json:"accept"`
	Refuse                []RefuseVector         `json:"refuse"`
	Tables                map[string]VectorTable `json:"tables"`
	Requests              []VectorRequest        `json:"requests"`

	// Round 15f-2 (version 2).
	Basic     []BasicVector     `json:"basic"`
	AuthID    []AuthIDVector    `json:"auth_id"`
	AuthHash  []AuthHashVector  `json:"auth_hash"`
	ClientKey []ClientKeyVector `json:"client_key"`
	Window    []WindowVector    `json:"window"`
	Cookie    []CookieVector    `json:"cookie"`
	Cache     []CacheVector     `json:"cache"`

	// Round 15f-3 (version 3).
	Case []CaseVector `json:"case"`
}

// CaseVector: the guards of a host in table form, the lookup key of a request
// (Key of its cleaned path), the length of the path of the route that matches
// as written (-1: none), and whether [CaseShadowed] refuses it (Want) with the
// path of the guard it names (WantPath, "" for the root).
type CaseVector struct {
	Name       string      `json:"name"`
	Guards     []GuardPath `json:"guards"`
	Key        string      `json:"key"`
	MatchedLen int         `json:"matched_len"`
	Want       bool        `json:"want"`
	WantPath   string      `json:"want_path"`
}

// BasicVector: an Authorization header, the user it names and how it reads:
// Kind is "ok", "bad" or "none". Password is the password of an "ok" one.
type BasicVector struct {
	Header   string `json:"header"`
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
	Kind     string `json:"kind"`
}

// AuthIDVector: the id of the record of a rule.
type AuthIDVector struct {
	Env    string `json:"env"`
	Holder string `json:"holder"`
	Path   string `json:"path"`
	Exact  bool   `json:"exact"`
	ID     string `json:"id"`
}

// AuthHashVector: the hash of a test password (Key is 64 hex digits).
type AuthHashVector struct {
	Key      string `json:"key"`
	User     string `json:"user"`
	Password string `json:"password"`
	Hash     string `json:"hash"`
}

// ClientKeyVector: the counter keys of a peer.
type ClientKeyVector struct {
	Peer string `json:"peer"`
	K64  string `json:"k64"`
	K48  string `json:"k48"`
}

// WindowVector: a fixed window and the seconds left of it.
type WindowVector struct {
	Unix       int64 `json:"unix"`
	Per        int   `json:"per"`
	N          int64 `json:"n"`
	RetryAfter int   `json:"retry_after"`
}

// CookieVector: a Set-Cookie line, the flags asked and what the visitor gets;
// OK false means the line is removed (Out is then empty).
type CookieVector struct {
	Line  string  `json:"line"`
	Flags Cookies `json:"flags"`
	Out   string  `json:"out,omitempty"`
	OK    bool    `json:"ok"`
}

// CacheVector: a Cache-Control value (Present false: none) and the value a
// password route's answer gets.
type CacheVector struct {
	In      string `json:"in"`
	Present bool   `json:"present"`
	Out     string `json:"out"`
}

// CleanVector: a raw path, its cleaned form, and whether a guarded host
// refuses its spelling.
type CleanVector struct {
	Raw       string `json:"raw"`
	Clean     string `json:"clean"`
	OK        bool   `json:"ok"`
	Ambiguous bool   `json:"ambiguous"`
}

// HostVector: a Host header or SNI name and its key.
type HostVector struct {
	Raw string `json:"raw"`
	Key string `json:"key"`
	OK  bool   `json:"ok"`
}

// EncodeVector: the request URI sent for a rewritten route.
type EncodeVector struct {
	Route    string `json:"route"`
	Rewrite  string `json:"rewrite"`
	Clean    string `json:"clean"`
	Query    string `json:"query"`
	Upstream string `json:"upstream"`
}

// LocationVector: the Location header of a redirect.
type LocationVector struct {
	Route    string `json:"route"`
	To       string `json:"to"`
	KeepPath bool   `json:"keep_path"`
	Clean    string `json:"clean"`
	Query    string `json:"query"`
	Location string `json:"location"`
}

// FieldsVector is a rule that [CheckFields] accepts. Round 15f-2: Auth is an
// auth record that [CheckAuth] accepts, and Timeout (seconds, 0 none) is
// checked with [CheckLongTimeout] against Fields.
type FieldsVector struct {
	Name    string      `json:"name"`
	Fields  Fields      `json:"fields"`
	Auth    *AuthRecord `json:"auth,omitempty"`
	Timeout int         `json:"timeout,omitempty"`
}

// RefuseVector is a rule that [CheckFields] (or [CheckAuth] on Auth, or
// [CheckLongTimeout] on Timeout) refuses, with the field it names.
type RefuseVector struct {
	Name    string      `json:"name"`
	Fields  Fields      `json:"fields"`
	Field   string      `json:"field"`
	Auth    *AuthRecord `json:"auth,omitempty"`
	Timeout int         `json:"timeout,omitempty"`
}

// problemsOf runs every check a vector names.
func problemsOf(f Fields, a *AuthRecord, timeout int) []Problem {
	ps := CheckFields(f)
	if a != nil {
		ps = append(ps, CheckAuth(*a)...)
	}
	return append(ps, CheckLongTimeout(f, timeout)...)
}

// VectorTable is a small table: the hosts and routes of a test.
type VectorTable struct {
	Auth   []AuthRecord  `json:"auth,omitempty"` // the table's auth list (round 15f-2)
	Hosts  []VectorHost  `json:"hosts"`
	Routes []VectorRoute `json:"routes"`
}

// VectorHost is a host of a vector table; TLS is the core's mode (auto,
// self-signed, off, cert).
type VectorHost struct {
	Host       string `json:"host"`
	TLS        string `json:"tls"`
	Guarded    bool   `json:"guarded,omitempty"`
	StripBasic bool   `json:"strip_basic,omitempty"` // a route of the host has a password
}

// VectorRoute is a route with the wire's field names. Backend is a letter the
// runner maps to a test backend; "" is no backend.
type VectorRoute struct {
	ID                     string `json:"id"`
	Host                   string `json:"host"`
	Path                   string `json:"path"`
	Backend                string `json:"backend"`
	AllowPlainHTTP         bool   `json:"allow_plain_http,omitempty"`
	MaxBodyBytes           int64  `json:"max_body_bytes,omitempty"`
	ResponseTimeoutSeconds int    `json:"response_timeout_seconds,omitempty"`
	Guards                 bool   `json:"guards,omitempty"` // the core's decision, as routes[].guards (round 15f-3)
	Fields
}

// VectorRequest is one request and what must come of it.
type VectorRequest struct {
	Name      string            `json:"name"`
	Group     string            `json:"group"`
	Table     string            `json:"table"`
	Scheme    string            `json:"scheme"`
	Host      string            `json:"host"`
	Method    string            `json:"method"`
	Raw       string            `json:"raw"` // the request target as written, sent as it is
	Peer      string            `json:"peer"`
	Headers   map[string]string `json:"headers"`
	BodyBytes int               `json:"body_bytes"`
	Want      VectorWant        `json:"want"`

	// Round 15f-2. Repeat sends the request N times (the last answer is
	// compared); Concurrent sends N at once against the slow backend letter
	// "s", which answers after HoldMS; Abort is "close", "h2_reset" or
	// "body_leave"; BackendHeaders are the backend's answer headers, a name
	// with one entry per line (Set-Cookie, Cache-Control).
	Repeat         int                 `json:"repeat,omitempty"`
	Concurrent     int                 `json:"concurrent,omitempty"`
	HoldMS         int                 `json:"hold_ms,omitempty"`
	Abort          string              `json:"abort,omitempty"`
	BackendHeaders map[string][]string `json:"backend_headers,omitempty"`
}

// VectorWant is the answer a request must get.
type VectorWant struct {
	Status   int               `json:"status"`
	Route    string            `json:"route"`    // the route id that answered, "" for none
	Backend  string            `json:"backend"`  // the backend letter that was reached, "" for none
	Upstream string            `json:"upstream"` // the request URI the backend saw
	Location string            `json:"location"`
	Headers  map[string]string `json:"headers"` // response headers, byte for byte
	Absent   []string          `json:"absent"`  // response headers that must not be there
	Reason   string            `json:"reason"`

	// Round 15f-2: the request headers the backend must see byte for byte,
	// the ones it must not see (lower case), and the Set-Cookie lines the
	// visitor gets, in order.
	UpstreamHeaders map[string]string `json:"upstream_headers,omitempty"`
	AbsentUpstream  []string          `json:"absent_upstream,omitempty"`
	SetCookie       []string          `json:"set_cookie,omitempty"`
}

// LoadVectors parses the vectors file and checks its structure: the version,
// the closed header list, names, tables, groups and peers. It does not check
// the answers (see [Vectors.Run]).
func LoadVectors(data []byte) (Vectors, error) {
	var v Vectors
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return Vectors{}, fmt.Errorf("vectors: %w", err)
	}
	if v.Version != VectorsVersion {
		return Vectors{}, fmt.Errorf("vectors: version %d, want %d", v.Version, VectorsVersion)
	}
	if !slices.Equal(v.ClosedResponseHeaders, ClosedResponseHeaders) {
		return Vectors{}, errors.New("vectors: closed_response_headers differ from ClosedResponseHeaders")
	}
	names := map[string]bool{}
	for _, list := range [][]string{names2(v.Accept), names3(v.Refuse)} {
		for _, n := range list {
			if n == "" || names[n] {
				return Vectors{}, fmt.Errorf("vectors: name %q is empty or used twice", n)
			}
			names[n] = true
		}
	}
	for name, t := range v.Tables {
		for i := range t.Routes {
			r := &t.Routes[i]
			if len(r.Allow) > 0 {
				r.AllowSet = true
			}
			if r.ID == "" || r.Host == "" {
				return Vectors{}, fmt.Errorf("vectors: table %s has a route without id or host", name)
			}
		}
	}
	reqNames := map[string]bool{}
	for _, q := range v.Requests {
		switch {
		case q.Name == "" || reqNames[q.Name]:
			return Vectors{}, fmt.Errorf("vectors: request name %q is empty or used twice", q.Name)
		case !slices.Contains(VectorGroups, q.Group):
			return Vectors{}, fmt.Errorf("vectors: request %s: unknown group %q", q.Name, q.Group)
		case !slices.Contains(VectorPeers, q.Peer):
			return Vectors{}, fmt.Errorf("vectors: request %s: peer %q is not one of %v", q.Name, q.Peer, VectorPeers)
		case q.Scheme != "http" && q.Scheme != "https":
			return Vectors{}, fmt.Errorf("vectors: request %s: scheme %q", q.Name, q.Scheme)
		case q.Repeat < 0 || q.Concurrent < 0 || q.HoldMS < 0:
			return Vectors{}, fmt.Errorf("vectors: request %s: a negative repeat, concurrent or hold_ms", q.Name)
		case !slices.Contains([]string{"", "close", "h2_reset", "body_leave"}, q.Abort):
			return Vectors{}, fmt.Errorf("vectors: request %s: abort %q", q.Name, q.Abort)
		}
		if _, ok := v.Tables[q.Table]; !ok {
			return Vectors{}, fmt.Errorf("vectors: request %s: no table %q", q.Name, q.Table)
		}
		reqNames[q.Name] = true
	}
	return v, nil
}

func names2(l []FieldsVector) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = x.Name
	}
	return out
}

func names3(l []RefuseVector) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = x.Name
	}
	return out
}

// Run checks the groups that are pure functions of this package (clean, hosts,
// encode, locations, accept, refuse) and returns one text per failure; none
// means all pass.
func (v Vectors) Run() []string {
	var fails []string
	bad := func(format string, args ...any) { fails = append(fails, fmt.Sprintf(format, args...)) }
	for _, c := range v.Clean {
		clean, ok := CleanPath(c.Raw)
		if ok != c.OK || clean != c.Clean {
			bad("clean %q: got %q, %v; want %q, %v", c.Raw, clean, ok, c.Clean, c.OK)
		}
		if Ambiguous(c.Raw) != c.Ambiguous {
			bad("ambiguous %q: got %v, want %v", c.Raw, !c.Ambiguous, c.Ambiguous)
		}
	}
	for _, h := range v.Hosts {
		key, ok := HostKey(h.Raw)
		if key != h.Key || ok != h.OK {
			bad("host %q: got %q, %v; want %q, %v", h.Raw, key, ok, h.Key, h.OK)
		}
	}
	for _, e := range v.Encode {
		if got := Upstream(e.Route, e.Rewrite, e.Clean, e.Query); got != e.Upstream {
			bad("upstream route %q rewrite %q clean %q query %q: got %q, want %q", e.Route, e.Rewrite, e.Clean, e.Query, got, e.Upstream)
		}
	}
	for _, l := range v.Locations {
		a := Answer{Status: 302, Location: l.To, KeepPath: l.KeepPath}
		if got := Location(a, l.Route, l.Clean, l.Query); got != l.Location {
			bad("location route %q to %q clean %q query %q: got %q, want %q", l.Route, l.To, l.Clean, l.Query, got, l.Location)
		}
	}
	for _, a := range v.Accept {
		if ps := problemsOf(a.Fields, a.Auth, a.Timeout); len(ps) > 0 {
			bad("accept %s: refused: %v", a.Name, ps)
		}
	}
	for _, r := range v.Refuse {
		ps := problemsOf(r.Fields, r.Auth, r.Timeout)
		if !slices.ContainsFunc(ps, func(p Problem) bool { return p.Field == r.Field }) {
			bad("refuse %s: want a problem on %q, got %v", r.Name, r.Field, ps)
		}
	}
	fails = append(fails, v.run2()...)
	for _, c := range v.Case {
		g, ok := CaseShadowed(c.Guards, c.Key, c.MatchedLen)
		if ok != c.Want || ok && g.Path != c.WantPath {
			bad("case %s: got %q, %v; want %q, %v", c.Name, g.Path, ok, c.WantPath, c.Want)
		}
	}
	return append(fails, v.runTables3()...)
}

// runTables3 checks the guards flag of the tables: a route that guards makes
// its host guarded. (The core decides which routes guard, see its guards
// function; the tables of round 15f-1 and 15f-2 carry no flag.)
func (v Vectors) runTables3() []string {
	var fails []string
	for name, t := range v.Tables {
		guarded := map[string]bool{}
		for _, h := range t.Hosts {
			guarded[h.Host] = h.Guarded
		}
		for _, r := range t.Routes {
			if r.Guards && !guarded[r.Host] {
				fails = append(fails, fmt.Sprintf("table %s: route %s guards but its host %s is not guarded", name, r.ID, r.Host))
			}
		}
	}
	return fails
}

// run2 checks the groups of round 15f-2 that are pure functions, and the
// soundness of the tables' auth lists.
func (v Vectors) run2() []string {
	var fails []string
	bad := func(format string, args ...any) { fails = append(fails, fmt.Sprintf(format, args...)) }
	for _, b := range v.Basic {
		user, cred, kind := BasicCredentials(b.Header)
		got := map[CredKind]string{CredNone: "none", CredBad: "bad", CredOK: "ok"}[kind]
		if got != b.Kind || kind == CredOK && (user != b.User || string(cred) != b.Password) {
			bad("basic %q: got %q (user %q), want %q (user %q)", b.Header, got, user, b.Kind, b.User)
		}
		if kind != CredOK && (user != "" || cred != nil) {
			bad("basic %q: a header that does not read gave a user or a password", b.Header)
		}
		if IsBasic(b.Header) != (b.Kind != "none") {
			bad("basic %q: IsBasic is %v", b.Header, !(b.Kind != "none"))
		}
	}
	for _, a := range v.AuthID {
		if got := AuthID(a.Env, a.Holder, a.Path, a.Exact); got != a.ID {
			bad("auth_id %s %s %q exact %v: got %s, want %s", a.Env, a.Holder, a.Path, a.Exact, got, a.ID)
		}
	}
	for _, a := range v.AuthHash {
		key, err := hex.DecodeString(a.Key)
		if err != nil || len(key) != 32 {
			bad("auth_hash %s: the key is not 64 hex digits", a.User)
			continue
		}
		if got := AuthHash(key, a.User, []byte(a.Password)); got != a.Hash {
			bad("auth_hash %s: got %s, want %s", a.User, got, a.Hash)
		}
		rec := AuthRecord{ID: AuthID("e", "s", "", false), Realm: DefaultRealm, Key: a.Key, Users: []AuthUser{{Name: a.User, Hash: a.Hash}}}
		if !VerifyBasic(rec, a.User, []byte(a.Password)) || VerifyBasic(rec, a.User, []byte(a.Password+"x")) {
			bad("auth_hash %s: VerifyBasic disagrees with the hash", a.User)
		}
	}
	for _, c := range v.ClientKey {
		addr, err := netip.ParseAddr(c.Peer)
		if err != nil {
			bad("client_key %q: not an address", c.Peer)
			continue
		}
		if k64, k48 := ClientKeys(addr); k64 != c.K64 || k48 != c.K48 {
			bad("client_key %s: got %q %q, want %q %q", c.Peer, k64, k48, c.K64, c.K48)
		}
	}
	for _, w := range v.Window {
		if n, r := Window(w.Unix, w.Per); n != w.N || r != w.RetryAfter {
			bad("window %d/%d: got %d %d, want %d %d", w.Unix, w.Per, n, r, w.N, w.RetryAfter)
		}
	}
	for _, c := range v.Cookie {
		out, ok := CookieFlags(c.Line, c.Flags)
		if ok != c.OK || out != c.Out {
			bad("cookie %q: got %q, %v; want %q, %v", c.Line, out, ok, c.Out, c.OK)
		}
	}
	for _, c := range v.Cache {
		if got := CacheControlPrivate(c.In, c.Present); got != c.Out {
			bad("cache %q (present %v): got %q, want %q", c.In, c.Present, got, c.Out)
		}
	}
	for name, t := range v.Tables {
		ids := map[string]bool{}
		for _, a := range t.Auth {
			if ps := CheckAuth(a); len(ps) > 0 {
				bad("table %s: auth %s: %v", name, a.ID, ps)
			}
			if ids[a.ID] {
				bad("table %s: auth id %s twice", name, a.ID)
			}
			ids[a.ID] = true
		}
		strip := map[string]bool{}
		for _, r := range t.Routes {
			if r.Auth != "" {
				strip[r.Host] = true
				if !ids[r.Auth] {
					bad("table %s: route %s names the auth record %s, which is not there", name, r.ID, r.Auth)
				}
			}
			if ps := CheckFields(r.Fields); len(ps) > 0 {
				bad("table %s: route %s: %v", name, r.ID, ps)
			}
			if ps := CheckLongTimeout(r.Fields, r.ResponseTimeoutSeconds); len(ps) > 0 {
				bad("table %s: route %s: %v", name, r.ID, ps)
			}
		}
		for _, h := range t.Hosts {
			if h.StripBasic != strip[h.Host] {
				bad("table %s: host %s has strip_basic %v, its routes say %v", name, h.Host, h.StripBasic, strip[h.Host])
			}
			if strip[h.Host] && !h.Guarded {
				bad("table %s: host %s has a password but is not guarded", name, h.Host)
			}
		}
	}
	return fails
}

// PeerAddr returns the request's peer address as the runner binds it.
func (q VectorRequest) PeerAddr() netip.Addr {
	a, err := netip.ParseAddr(q.Peer)
	if err != nil {
		return netip.Addr{}
	}
	return a
}
