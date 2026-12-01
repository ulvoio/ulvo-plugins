package sdktest

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The conformance group "rules" (round 15f-1, PROTOCOL.md 13.12 and 14): the
// rules by path. Each case runs the vector group of the same name: real HTTP
// and HTTPS requests, written byte for byte, through the proxy, and compares
// the status, the request URI the backend saw, the Location, the response
// headers and the reason of the access line. The vectors of testdata/
// rules15f.json run as they are; the groups that file does not hold yet are in
// proxycases_round15f_data.go in the same types.
//
// A case needs the features its vectors use: a plugin whose hello lacks one
// skips that case with the name of the feature (rules_features_hello fails
// first, so a plugin that declares nothing does not pass by skipping).

// features15f1 is how many of pathrule.Features (the first ones) are round 15f-1's.
const features15f1 = 6

//go:embed testdata/rules15f.json
var rules15fJSON []byte

// RunProxyRules runs the group "rules" alone.
func RunProxyRules(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyRulesCases)
}

// ProxyRulesCases lists the names of the cases of the group "rules".
func ProxyRulesCases() []string { return caseNames(proxyRulesCases) }

var proxyRulesCases = []pcase{
	{"rules_features_hello", caseRulesFeaturesHello},
	{"rules_clean_path_guarded", vectorCase("rules_clean_path_guarded", "guard", "address")},
	{"rules_clean_path_unguarded", vectorCase("rules_clean_path_unguarded")},
	{"rules_exact_and_prefix", vectorCase("rules_exact_and_prefix", "exact")},
	{"rules_exact_host_no_wildcard", vectorCase("rules_exact_host_no_wildcard")},
	{"rules_host_spellings", vectorCase("rules_host_spellings")},
	{"rules_rewrite", caseRulesRewrite},
	{"rules_redirect", vectorCase("rules_redirect", "answer")},
	{"rules_response_headers", vectorCase("rules_response_headers", "response_headers", "answer", "address")},
	{"rules_addresses", vectorCase("rules_addresses", "address")},
	{"rules_order", vectorCase("rules_order", "address", "answer", "guard")},
	{"rules_limits", vectorCase("rules_limits")},
	{"rules_failure_modes", caseRulesFailureModes},
	{"rules_refuse_vectors", caseRulesRefuseVectors},
}

// --- features ---

// missing returns the features the hello of the plugin lacks.
func (f *pfx) missingFeatures(want []string) []string {
	var have []string
	if hs := f.core.Hellos(); len(hs) > 0 {
		have = hs[len(hs)-1].Features
	}
	var out []string
	for _, w := range want {
		if !slices.Contains(have, w) {
			out = append(out, w)
		}
	}
	return out
}

func (f *pfx) needFeatures(t *testing.T, want ...string) {
	t.Helper()
	if m := f.missingFeatures(want); len(m) > 0 {
		t.Skipf("the hello of this plugin does not declare the feature %s, which this case needs (rules_features_hello says what it declares)", strings.Join(m, ", "))
	}
}

// caseRulesFeaturesHello: the hello speaks 0.3, declares every feature of
// pathrule.Features (each once) and the manifest's [proxy] features list the
// same names; a table with visitor_address_header and an address rule is
// refused as a whole.
func caseRulesFeaturesHello(t *testing.T, f *pfx) {
	hs := f.core.Hellos()
	if len(hs) != 1 {
		t.Fatalf("want one hello, got %d", len(hs))
	}
	h := hs[0]
	if len(h.Protocols) != 1 || h.Protocols[0] != "0.3" {
		t.Errorf("hello protocols %v, want [0.3]", h.Protocols)
	}
	got := slices.Clone(h.Features)
	sort.Strings(got)
	// The features of round 15f-1 are all required; the six of round 15f-2 are
	// rules2_features_hello's, because a plugin whose trial failed does not
	// declare its feature.
	for _, w := range pathrule.Features[:features15f1] {
		if !slices.Contains(got, w) {
			t.Errorf("hello features %v lack %q (sdk.Plugin.Features)", h.Features, w)
		}
	}
	if len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Errorf("hello features %v name a feature twice", h.Features)
	}
	for _, g := range got {
		if !slices.Contains(pathrule.Features, g) {
			t.Errorf("hello feature %q is not one of pathrule.Features", g)
		}
	}
	m := slices.Clone(f.core.opts.Manifest.Features)
	sort.Strings(m)
	if !slices.Equal(m, got) {
		t.Errorf("the manifest's [proxy] features are %v, the hello's are %v: they must be the same names (set ProxyTarget.Manifest.Features from podos-plugin.toml)", f.core.opts.Manifest.Features, h.Features)
	}

	b := newBackend(t, "a", nil)
	r := rt("r-1", "app.example.com", "/", b)
	r.Allow, r.AllowSet = []string{"10.0.0.0/8"}, true
	tbl := f.table(nil, r)
	tbl.Policy.VisitorAddressHeader = "X-Real-Ip"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := f.core.ProxyApply(ctx, tbl); err == nil {
		t.Errorf("a table with policy.visitor_address_header and an address rule must be refused: the peer is the only address a rule sees")
	}
}

// --- the runner ---

// ruleVec is one request of a vector group, with what the file's type cannot
// say: the SNI when it is not the host, and a chunked body.
type ruleVec struct {
	pathrule.VectorRequest
	SNI     string        // TLS server name; "" is the host without port and dot
	Chunked bool          // the body is sent with Transfer-Encoding: chunked, in chunks of 1000 bytes
	Timeout time.Duration // how long the answer may take; 0 is 10 s
	Min     time.Duration // the answer may not come sooner than this (a timeout)
	Max     time.Duration // nor later than this
	Skip    []string      // names of ProxyTarget.Skip that skip this request ("rules_limits/chunked_body")
	// With Repeat, the earlier requests that reached backend PriorBackend
	// (PriorHits of them); the last request's want is checked as usual.
	PriorBackend string
	PriorHits    int
	// AlignPer (seconds) and AlignRoom: before the vector's requests the runner
	// waits for the start of the next counter window of that length when less
	// than AlignRoom of the current one is left, so a counter's window border
	// does not fall inside the vector (the wait is logged).
	AlignPer  int
	AlignRoom time.Duration
	// After is called with the last answer: a check the want cannot say
	// (a Retry-After in a range, a body text).
	After func(t *testing.T, resp *http.Response, body []byte)
	// Loose: the backend may have been reached (it got the head of a request
	// whose body was cut, or the answer was cut by a timeout); only the status,
	// the reason and the headers are compared.
	Loose bool
}

// ruleBackends are the test backends of a case, by the letter the vectors use.
type ruleBackends struct {
	t  *testing.T
	mu sync.Mutex
	m  map[string]*backend
	// seen is what each backend got, by letter.
	seen map[string][]ruleSeen
	// reply are answer headers a backend adds to every answer and hold a delay
	// before it answers, by letter (round 15f-2: set for one request or case).
	reply map[string]http.Header
	hold  map[string]time.Duration
}

type ruleSeen struct {
	URI    string
	Header http.Header
	Body   int64
}

func newRuleBackends(t *testing.T) *ruleBackends {
	return &ruleBackends{t: t, m: map[string]*backend{}, seen: map[string][]ruleSeen{}, reply: map[string]http.Header{}, hold: map[string]time.Duration{}}
}

// get starts the backend of a letter. It answers 200 with the letter as body;
// a request header "X-Reply-Name: v" makes it answer with the header "Name: v"
// (so the vectors say what the application answers), and "X-Delay-Ms" delays
// the answer.
func (b *ruleBackends) get(letter string) *backend {
	b.mu.Lock()
	defer b.mu.Unlock()
	if x, ok := b.m[letter]; ok {
		return x
	}
	x := newBackend(b.t, letter, func(w http.ResponseWriter, r *http.Request) {
		// The request is recorded when it arrives, and its body size when the body
		// has been read: a request the proxy cut short (a chunked body over the
		// limit) is read to its end only after the proxy has answered, and a record
		// made then fell into the count of the next request (a flake of
		// limits/chunked_within/80 on the reference proxy).
		b.mu.Lock()
		at := len(b.seen[letter])
		b.seen[letter] = append(b.seen[letter], ruleSeen{URI: r.RequestURI, Header: r.Header.Clone()})
		b.mu.Unlock()
		n, _ := io.Copy(io.Discard, r.Body)
		b.mu.Lock()
		b.seen[letter][at].Body = n
		reply, hold := b.reply[letter], b.hold[letter]
		b.mu.Unlock()
		for k, vs := range reply {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		if hold > 0 {
			select {
			case <-time.After(hold):
			case <-r.Context().Done():
			}
		}
		for k, v := range r.Header {
			if name, ok := strings.CutPrefix(k, "X-Reply-"); ok {
				for _, x := range v {
					w.Header().Add(name, x)
				}
			}
		}
		if d := r.Header.Get("X-Delay-Ms"); d != "" {
			var ms int
			_, _ = fmt.Sscanf(d, "%d", &ms)
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		_, _ = io.WriteString(w, letter)
	})
	b.m[letter] = x
	return x
}

func (b *ruleBackends) count(letter string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.seen[letter])
}

func (b *ruleBackends) last(letter string) ruleSeen {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.seen[letter]
	if len(s) == 0 {
		return ruleSeen{}
	}
	return s[len(s)-1]
}

// letters is every backend letter a case started.
func (b *ruleBackends) letters() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for l := range b.m {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// ruleTable builds a table of a group once the backends exist.
type ruleTable func(f *pfx, bk *ruleBackends) sdk.ProxyTable

// ruleGroup is a vector group: its tables and its requests.
type ruleGroup struct {
	name   string
	tables map[string]ruleTable
	reqs   []ruleVec
}

type rulesRun struct {
	name    string
	t       *testing.T
	f       *pfx
	bk      *ruleBackends
	tables  map[string]ruleTable
	current string
	tbl     sdk.ProxyTable // the table in force (guardRoute)
	// lines expected per route id, in the order of the requests
	expect map[string][]expectLine
	// requests without a route that were answered as the vectors say, by class
	// of status (1xx at 0; only the 4xx are asserted), and the proxy's
	// counters before the first of them
	unrouted [sdk.StatusClasses]uint64
	base     sdk.ProxyCounters
	haveBase bool
}

type expectLine struct {
	name, reason string
	status       int
	anyReason    bool // the earlier requests of a repeat: only the status is known
}

// vectorCase is the case of a vector group: the file's requests of the group
// and the ones of proxycases_round15f_data.go.
func vectorCase(group string, needs ...string) func(*testing.T, *pfx) {
	return func(t *testing.T, f *pfx) {
		f.needFeatures(t, needs...)
		runRuleGroup(t, f, mustRuleGroup(t, group))
	}
}

func runRuleGroup(t *testing.T, f *pfx, g ruleGroup) *rulesRun {
	rr := &rulesRun{name: g.name, t: t, f: f, bk: newRuleBackends(t), tables: g.tables, expect: map[string][]expectLine{}}
	rr.runAll(g.reqs)
	return rr
}

func mustRuleGroup(t *testing.T, group string) ruleGroup {
	t.Helper()
	g, err := loadRuleGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// loadRuleGroup joins the file's requests of a group with the inline ones.
func loadRuleGroup(group string) (ruleGroup, error) {
	v, err := pathrule.LoadVectors(rules15fJSON)
	if err != nil {
		return ruleGroup{}, err
	}
	g := ruleGroup{name: group, tables: map[string]ruleTable{}}
	for _, q := range v.Requests {
		if q.Group == group {
			g.reqs = append(g.reqs, ruleVec{VectorRequest: q})
			if _, ok := g.tables[q.Table]; !ok {
				g.tables[q.Table] = fileTable(v.Tables[q.Table])
			}
		}
	}
	inline := inlineRuleGroup(group)
	for n, tb := range inline.tables {
		if _, dup := g.tables[n]; dup {
			return ruleGroup{}, fmt.Errorf("inline table %s of %s has the name of a table of the file", n, group)
		}
		g.tables[n] = tb
	}
	g.reqs = append(g.reqs, inline.reqs...)
	if len(g.reqs) == 0 {
		return ruleGroup{}, fmt.Errorf("no vectors of group %s", group)
	}
	return g, nil
}

// fileTable turns a table of the vectors file into a wire table.
func fileTable(vt pathrule.VectorTable) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		var hosts []sdk.ProxyHost
		for _, h := range vt.Hosts {
			var ph sdk.ProxyHost
			if h.TLS == "off" {
				ph = plainHost(h.Host)
			} else {
				ph = f.tlsHost(h.Host, false, false)
			}
			ph.Guarded = h.Guarded
			ph.StripBasic = h.StripBasic
			// A host with a password redirects port 80 to HTTPS, as the core's
			// encode makes it (AllowPlainHTTP is forced off on a password route).
			ph.RedirectHTTPS = h.StripBasic && h.TLS != "off"
			hosts = append(hosts, ph)
		}
		var routes []sdk.ProxyRoute
		for _, vr := range vt.Routes {
			r := bk.route(vr.ID, vr.Host, vr.Path, vr.Backend)
			r.AllowPlainHTTP = vr.AllowPlainHTTP
			r.Guards = vr.Guards
			if vr.MaxBodyBytes > 0 {
				r.MaxBodyBytes = vr.MaxBodyBytes
			}
			if vr.ResponseTimeoutSeconds > 0 {
				r.ResponseTimeoutSeconds = vr.ResponseTimeoutSeconds
			}
			setFields(&r, vr.Fields)
			routes = append(routes, r)
		}
		tbl := f.table(hosts, routes...)
		for _, a := range vt.Auth {
			ar := sdk.ProxyAuthRecord{ID: a.ID, Realm: a.Realm, Key: a.Key, Users: []sdk.ProxyAuthUser{}}
			for _, u := range a.Users {
				ar.Users = append(ar.Users, sdk.ProxyAuthUser{Name: u.Name, Hash: u.Hash})
			}
			tbl.Auth = append(tbl.Auth, ar)
		}
		return tbl
	}
}

// route is a wire route of the vectors' form: path "" is the root ("/" on
// the wire), the backend is a letter ("" none).
func (b *ruleBackends) route(id, host, path, letter string) sdk.ProxyRoute {
	if path == "" {
		path = "/"
	}
	r := rt(id, host, path)
	r.AllowPlainHTTP = true
	if letter != "" {
		r.Backends = []sdk.ProxyBackend{{Addr: b.get(letter).addr, Weight: 1}}
	}
	return r
}

// setFields copies the rule fields of the vectors' form onto a route.
func setFields(r *sdk.ProxyRoute, f pathrule.Fields) {
	r.Exact, r.Rewrite = f.Exact, f.Rewrite
	r.NoDefaultHeaders = f.NoDefaultHeaders
	r.Allow, r.AllowSet, r.Deny = f.Allow, f.AllowSet, f.Deny
	if a := f.Answer; a != nil {
		r.Answer = &sdk.ProxyAnswer{Status: a.Status, Location: a.Location, KeepPath: a.KeepPath}
	}
	if h := f.ResponseHeaders; h != nil {
		r.ResponseHeaders = &sdk.ProxyHeaders{Set: h.Set, Add: h.Add, Remove: h.Remove}
	}
	r.Auth = f.Auth
	if x := f.Rate; x != nil {
		r.Rate = &sdk.ProxyRate{ID: x.ID, Requests: x.Requests, PerSeconds: x.PerSeconds}
	}
	if x := f.MaxRequests; x != nil {
		r.MaxRequests = &sdk.ProxyInFlight{ID: x.ID, Requests: x.Requests}
	}
	if x := f.Cookies; x != nil {
		r.Cookies = &sdk.ProxyCookies{Secure: x.Secure, HTTPOnly: x.HTTPOnly, SameSite: x.SameSite}
	}
	if x := f.RequestHeaders; x != nil {
		r.RequestHeaders = &sdk.ProxyReqHeaders{Set: x.Set, Remove: x.Remove}
	}
}

func (rr *rulesRun) apply(name string) {
	rr.t.Helper()
	// the core drops the lines of a route that the next table does not hold
	rr.checkLines()
	rr.expect = map[string][]expectLine{}
	build, ok := rr.tables[name]
	if !ok {
		rr.t.Fatalf("no table %q", name)
	}
	tbl := build(rr.f, rr.bk)
	rr.tbl = tbl
	for _, r := range tbl.Routes {
		if ps := pathrule.CheckFields(adapter.Fields(r)); len(ps) > 0 {
			rr.t.Fatalf("sdktest: table %s: route %s holds a rule the shared check refuses: %v", name, r.ID, ps)
		}
	}
	rr.f.apply(tbl)
	rr.current = name
}

func (rr *rulesRun) runAll(reqs []ruleVec) {
	t := rr.t
	t.Helper()
	for _, q := range reqs {
		t.Run(q.Name, func(t *testing.T) {
			rr.f.subSkip(t, rr.name+"/"+q.Name) // a gap of one vector
			for _, n := range q.Skip {
				rr.f.subSkip(t, n)
			}
			if q.Table != rr.current {
				rr.apply(q.Table)
			}
			if !rr.haveBase {
				// after the first table (its probes are unrouted requests too)
				rr.base, rr.haveBase = rr.quietCounters(), true
			}
			rr.runOne(t, q)
		})
	}
	rr.checkLines()
	rr.checkUnrouted()
}

// dial connects as the vector's peer.
func (rr *rulesRun) dial(q ruleVec) (net.Conn, error) {
	c := rr.f.core
	addr := c.HTTPAddr()
	if q.Scheme == "https" {
		addr = c.HTTPSAddr()
	}
	if pa := q.PeerAddr(); pa.Is6() && !pa.Is4In6() {
		if !c.HasIPv6() {
			return nil, errNoIPv6
		}
		if err := ensurePeerRoute(pa); err != nil {
			return nil, err
		}
		addr = c.HTTPAddr6()
		if q.Scheme == "https" {
			addr = c.HTTPSAddr6()
		}
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	if q.Peer != "127.0.0.1" {
		d.LocalAddr = &net.TCPAddr{IP: net.IP(q.PeerAddr().AsSlice())}
	}
	return d.Dial("tcp", addr)
}

func (rr *rulesRun) runOne(t *testing.T, q ruleVec) {
	t.Helper()
	rr.align(q)
	before := map[string]int{}
	for _, l := range rr.bk.letters() {
		before[l] = rr.bk.count(l)
	}
	daemonBefore := rr.f.daemon.count()
	if q.Concurrent > 0 || q.Abort != "" {
		t.Fatalf("%s: concurrent and abort run as Go cases (proxycases_round15f2.go), not as vector requests", q.Name)
	}
	rr.setBackendHeaders(q)
	started := time.Now()
	resp, body, err := rr.exchange(t, q)
	elapsed := time.Since(started)
	// repeat: the earlier answers are not compared (their lines are expected
	// as they came: the status of each, any reason); the last one is.
	for i := 1; err == nil && i < q.Repeat; i++ {
		if w := q.Want; w.Route != "" {
			rr.expect[w.Route] = append(rr.expect[w.Route], expectLine{name: q.Name, status: resp.StatusCode, anyReason: true})
		}
		resp, body, err = rr.exchange(t, q)
		elapsed = time.Since(started)
	}
	rr.clearBackendHeaders(q)
	if err != nil {
		if errors.Is(err, errPeerUnusable) {
			t.Skip(err.Error())
		}
		t.Fatalf("%s: %v", q.Name, err)
	}
	w := q.Want
	// The 400 of the guard has the id of the route the cleaned path chose and
	// the reason bad_request (13.12): a vector that says 400 and no route, on a
	// guarded host whose path the guard refuses, is that request.
	if w.Status == 400 && w.Route == "" {
		if id := rr.guardRoute(q); id != "" {
			w.Route, w.Reason = id, sdk.ReasonBadRequest
		}
	}
	// the 403 of an address rule has a fixed body (13.12), like 401 and 429
	if w.Status == 403 && w.Reason == sdk.ReasonAddress && q.Method != "HEAD" && string(body) != "403 Forbidden" {
		t.Errorf("%s: the 403 of an address rule has the body %q, want %q", q.Name, clipBody(body), "403 Forbidden")
	}
	if q.Min > 0 && elapsed < q.Min {
		t.Errorf("%s: answered after %s, want at least %s (the route's timeout)", q.Name, elapsed.Round(time.Millisecond), q.Min)
	}
	if q.Max > 0 && elapsed > q.Max {
		t.Errorf("%s: answered after %s, want at most %s (the route's timeout)", q.Name, elapsed.Round(time.Millisecond), q.Max)
	}
	if resp.StatusCode != w.Status {
		t.Errorf("%s: %s %s://%s%s as %s: want status %d, got %d (%q)", q.Name, q.Method, q.Scheme, q.Host, q.Raw, q.Peer, w.Status, resp.StatusCode, clipBody(body))
	}
	if w.Location != "" || resp.Header.Get("Location") != "" {
		checkLocation(t, q, resp.Header.Get("Location"))
	}
	for k, v := range w.Headers {
		if got := strings.Join(resp.Header.Values(k), ", "); got != v {
			t.Errorf("%s: response header %s: want %q, got %q", q.Name, k, v, got)
		}
	}
	for _, k := range w.Absent {
		if v := resp.Header.Values(k); len(v) > 0 {
			t.Errorf("%s: response header %s must be absent, got %q", q.Name, k, v)
		}
	}
	// which backend was reached
	for _, l := range rr.bk.letters() {
		if q.Loose {
			break
		}
		n := rr.bk.count(l) - before[l]
		wantN := 0
		if l == w.Backend {
			wantN = 1
		}
		if l == q.PriorBackend {
			wantN += q.PriorHits // the earlier requests of a repeat that reached it
		}
		if n != wantN {
			t.Errorf("%s: backend %s reached %d times (last %q), want %d (backend %q)", q.Name, l, n, rr.bk.last(l).URI, wantN, w.Backend)
		}
	}
	if w.Backend != "" && w.Backend != "daemon" && !q.Loose {
		if rr.bk.count(w.Backend) > before[w.Backend] {
			last := rr.bk.last(w.Backend)
			if last.URI != w.Upstream {
				t.Errorf("%s: backend %s saw the request URI %q, want %q", q.Name, w.Backend, last.URI, w.Upstream)
			}
			checkUpstreamHeaders(t, q.Name, last.Header, w)
		}
	}
	checkSetCookie(t, q.Name, resp.Header, w)
	if q.After != nil {
		q.After(t, resp, body)
	}
	if d := rr.f.daemon.count() - daemonBefore; (w.Backend == "daemon") != (d > 0) || d > 1 {
		t.Errorf("%s: the daemon backend got %d requests (want one if and only if backend is daemon)", q.Name, d)
	}
	if w.Route != "" && !t.Failed() {
		rr.expect[w.Route] = append(rr.expect[w.Route], expectLine{name: q.Name, reason: countedReason(q, w), status: w.Status})
	}
	// Only the 4xx are asserted: a vector's empty route also stands for the
	// daemon's routes (ACME) and the proxies differ on what they count for the
	// HTTPS redirect.
	if w.Route == "" && !t.Failed() && w.Status >= 400 && w.Status < 500 {
		rr.unrouted[w.Status/100-1]++
	}
}

// quietCounters waits until the proxy's counters stop moving and returns them.
func (rr *rulesRun) quietCounters() sdk.ProxyCounters {
	var base sdk.ProxyCounters
	waitUntil(rr.t, 20*time.Second, "the counters of the proxy to be quiet", func() bool {
		p1, ok := rr.f.core.ProxyCounters()
		time.Sleep(1500 * time.Millisecond)
		p2, _ := rr.f.core.ProxyCounters()
		base = p2
		return ok && p1.LinesRead == p2.LinesRead
	})
	return base
}

// checkUnrouted compares the 4xx the proxy counted as "no route took it" with
// the 4xx of the group that have no route (the guarded host's 400, an invalid
// path, an unknown host, a refused internal path), and checks that none of
// them was sent on as a request line.
func (rr *rulesRun) checkUnrouted() {
	t := rr.t
	t.Helper()
	if t.Failed() || !rr.haveBase {
		return
	}
	const class = 3 // 4xx
	want := rr.unrouted[class]
	var got uint64
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		p, _ := rr.f.core.ProxyCounters()
		got = 0
		if len(p.Unrouted) > class && len(rr.base.Unrouted) > class {
			got = p.Unrouted[class] - rr.base.Unrouted[class]
		}
		if got >= want || time.Now().After(end) {
			break
		}
	}
	if got != want {
		t.Errorf("4xx no route took: counted %d, want %d (the group's 4xx without a route)", got, want)
	}
	if n := rr.f.core.ProxyDropped(); n != 0 {
		t.Errorf("%d request lines of an unrouted request were sent on (the core drops them)", n)
	}
}

func clipBody(b []byte) string {
	if len(b) > 80 {
		b = b[:80]
	}
	return string(b)
}

// checkLocation compares a Location; {port} in the wanted value stands for
// the port of the HTTPS listener (the proxy may or may not write it).
func checkLocation(t *testing.T, q ruleVec, got string) {
	t.Helper()
	want := q.Want.Location
	// An https:// Location without a port is the proxy's redirect to its HTTPS
	// listener, which the test servers run on another port than 443.
	if wu, err := url.Parse(want); err == nil && wu.Scheme == "https" && wu.Port() == "" && !strings.Contains(want, "{port}") {
		want = "https://" + wu.Host + "{port}" + wu.RequestURI()
	}
	if strings.Contains(want, "{port}") {
		gu, err := url.Parse(got)
		wu, werr := url.Parse(strings.ReplaceAll(want, "{port}", ""))
		if err != nil || werr != nil || gu.Scheme != wu.Scheme || gu.Hostname() != wu.Hostname() || gu.RequestURI() != wu.RequestURI() {
			t.Errorf("%s: Location %q, want %q (the port may be there)", q.Name, got, want)
		}
		return
	}
	if got != want {
		t.Errorf("%s: Location %q, want %q", q.Name, got, want)
	}
}

var (
	errPeerUnusable = errors.New("peer cannot be used")
	errNoIPv6       = errors.New("no IPv6 loopback")
)

// exchange writes the request as the vector says and reads the first answer.
func (rr *rulesRun) exchange(t *testing.T, q ruleVec) (*http.Response, []byte, error) {
	conn, err := rr.dial(q)
	if err != nil {
		if errors.Is(err, errNoIPv6) {
			return nil, nil, fmt.Errorf("%w: this host has no IPv6 loopback, so the fake core's listeners are IPv4 only and a peer of ::1 cannot reach them", errPeerUnusable)
		}
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			return nil, nil, fmt.Errorf("%w: cannot bind the source address %s (%v); on Linux the local route of 2001:db8::/32 on lo and net.ipv6.ip_nonlocal_bind=1 make it possible", errPeerUnusable, q.Peer, err)
		}
		if q.Peer != "127.0.0.1" && runtime.GOOS != "linux" {
			return nil, nil, fmt.Errorf("%w: this system has no local address %s (%v); the case runs on Linux", errPeerUnusable, q.Peer, err)
		}
		return nil, nil, err
	}
	defer conn.Close()
	limit := q.Timeout
	if limit == 0 {
		limit = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(limit))
	var c net.Conn = conn
	if q.Scheme == "https" {
		sni := q.SNI
		if sni == "" {
			sni = strings.ToLower(strings.TrimSuffix(strings.Split(q.Host, ":")[0], "."))
		}
		tc := tlsClient(conn, sni, rr.f)
		if err := tc.Handshake(); err != nil {
			return nil, nil, fmt.Errorf("TLS handshake with %q: %w", sni, err)
		}
		c = tc
	}
	method := q.Method
	if method == "" {
		method = "GET"
		if q.BodyBytes > 0 {
			method = "POST"
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, q.Raw, q.Host)
	names := make([]string, 0, len(q.Headers))
	for k := range q.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(&sb, "%s: %s\r\n", k, q.Headers[k])
	}
	var payload string
	switch {
	case q.BodyBytes > 0 && q.Chunked:
		sb.WriteString("Transfer-Encoding: chunked\r\n")
		var p strings.Builder
		for left := q.BodyBytes; left > 0; {
			n := min(left, 1000)
			fmt.Fprintf(&p, "%x\r\n%s\r\n", n, strings.Repeat("x", n))
			left -= n
		}
		p.WriteString("0\r\n\r\n")
		payload = p.String()
	case q.BodyBytes > 0:
		fmt.Fprintf(&sb, "Content-Length: %d\r\n", q.BodyBytes)
		payload = strings.Repeat("x", q.BodyBytes)
	}
	sb.WriteString("Connection: close\r\n\r\n")
	_, _ = io.WriteString(c, sb.String())
	_, _ = io.WriteString(c, payload) // the proxy may answer first and close: the answer is what counts
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		return nil, nil, fmt.Errorf("no answer to %s %s: %w", method, q.Raw, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, data, nil
}

// checkLines compares the request lines of the routes with the requests the
// group sent: one line each, in order, with the status and the reason.
func (rr *rulesRun) checkLines() {
	t := rr.t
	t.Helper()
	if t.Failed() {
		return
	}
	ids := make([]string, 0, len(rr.expect))
	for id := range rr.expect {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		want := rr.expect[id]
		var got []sdk.ProxyLine
		deadline := time.Now().Add(10 * time.Second)
		for {
			got = got[:0]
			for _, l := range rr.f.core.ProxyLines(id) {
				if l.Method != "" {
					got = append(got, l)
				}
			}
			if len(got) >= len(want) || time.Now().After(deadline) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if len(got) != len(want) {
			t.Errorf("route %s: %d request lines for %d requests (first request without a line: %s)", id, len(got), len(want), want[min(len(got), len(want)-1)].name)
			continue
		}
		for i, w := range want {
			if got[i].Status != w.status || (!w.anyReason && got[i].Reason != w.reason) {
				t.Errorf("route %s, request %s: line has status %d reason %q, want status %d reason %q", id, w.name, got[i].Status, got[i].Reason, w.status, w.reason)
			}
		}
		// A route's own answer (and its refusals) is a request of that route:
		// counted as well as logged.
		var counted uint64
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			rc, _ := rr.f.core.RouteCounters(id)
			if counted = sumOf(rc.Status); counted >= uint64(len(want)) || time.Now().After(end) {
				break
			}
		}
		if counted != uint64(len(want)) {
			t.Errorf("route %s: %d requests counted for %d requests of the group", id, counted, len(want))
		}
	}
}
