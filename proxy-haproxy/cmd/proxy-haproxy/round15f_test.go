package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-1: the rule fields live in maps, never in haproxy.cfg.

func ruleTable() sdk.ProxyTable {
	t := testTable()
	t.Hosts[0].Guarded = true
	t.Routes = append(t.Routes,
		sdk.ProxyRoute{ID: "r-adm", Host: "app.example.com", Path: "/admin", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.4:8080"}},
			Allow: []string{"10.0.0.0/8", "2001:db8::/32"}, AllowSet: true, Deny: []string{"10.1.0.0/16"}},
		sdk.ProxyRoute{ID: "r-rw", Host: "app.example.com", Path: "/old", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.5:8080"}}, Rewrite: "/new/base"},
		sdk.ProxyRoute{ID: "r-ex", Host: "app.example.com", Path: "/docs", Exact: true, Backends: []sdk.ProxyBackend{{Addr: "10.88.0.6:8080"}}},
		sdk.ProxyRoute{ID: "r-st", Host: "app.example.com", Path: "/gone", Answer: &sdk.ProxyAnswer{Status: 410}},
		sdk.ProxyRoute{ID: "r-rd", Host: "app.example.com", Path: "/moved", Answer: &sdk.ProxyAnswer{Status: 301, Location: "https://example.org/base", KeepPath: true}},
		sdk.ProxyRoute{ID: "r-hd", Host: "app.example.com", Path: "/h", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.7:8080"}},
			ResponseHeaders:  &sdk.ProxyHeaders{Set: [][2]string{{"X-A", "a b;c,d=e \"q\" #"}}, Add: [][2]string{{"X-B", "1"}}, Remove: []string{"Server-Timing"}},
			NoDefaultHeaders: []string{"x-frame-options"}},
	)
	return t
}

func parseSplit(t testing.TB, tb sdk.ProxyTable) *model {
	t.Helper()
	sp, err := adapter.SplitRules(tb)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parse(sp.Table)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// No rule text reaches the configuration: the head and the backends are equal
// to those of the same table without rule fields apart from what the routes
// need as backends, and every rule value is in a map, percent-encoded.
func TestRuleFieldsAreOnlyInMaps(t *testing.T) {
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	m := parseSplit(t, ruleTable())
	f := m.text(l, testListeners(), true)
	for _, secret := range []string{"new/base", "example.org", "a b;c,d=e", "Server-Timing", "2001:db8", "10.1.0.0"} {
		if strings.Contains(f.cfg(), secret) {
			t.Errorf("rule text %q is in haproxy.cfg", secret)
		}
	}
	safe := regexp.MustCompile(`^[A-Za-z0-9%;,=/.-]+$`)
	for _, name := range []string{"rw", "ans", "hdr", "addr"} {
		if f.Maps[name] == "" {
			t.Errorf("map %s is empty", name)
		}
		for _, ln := range strings.Split(strings.TrimRight(f.Maps[name], "\n"), "\n") {
			k, v, ok := strings.Cut(ln, " ")
			if !ok || strings.Contains(v, " ") || !safe.MatchString(k) || !safe.MatchString(v) {
				t.Errorf("map %s: line %q is not key, one blank, one safe token", name, ln)
			}
		}
	}
	// the head of a table with other rules is the same text: a rule change is a map commit
	t2 := ruleTable()
	t2.Routes[len(t2.Routes)-1].ResponseHeaders.Set = [][2]string{{"X-A", "other"}}
	t2.Routes[len(t2.Routes)-5].Rewrite = "/else"
	t2.Routes[len(t2.Routes)-6].Allow = []string{"192.168.0.0/16"}
	f2 := parseSplit(t, t2).text(l, testListeners(), true)
	if f.Head != f2.Head || f.Backends != f2.Backends {
		t.Errorf("a rule change changes the head or the backends")
	}
	if f.Maps["hdr"] == f2.Maps["hdr"] || f.Maps["rw"] == f2.Maps["rw"] || f.Maps["addr"] == f2.Maps["addr"] {
		t.Errorf("a rule change did not change its map")
	}
}

func TestMapsOfRules(t *testing.T) {
	m := parseSplit(t, ruleTable())
	f := m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true)
	if !strings.Contains(f.Maps["exact80"], "app.example.com/docs r-ex\n") || !strings.Contains(f.Maps["exact443"], "app.example.com/docs r-ex\n") {
		t.Errorf("exact maps: %q %q", f.Maps["exact80"], f.Maps["exact443"])
	}
	for _, name := range []string{"route80", "route443"} {
		if strings.Contains(f.Maps[name], "/docs/") {
			t.Errorf("the exact route is in the prefix map %s", name)
		}
	}
	if !strings.Contains(f.Maps["hosts"], "app.example.com xrhge\n") && !strings.Contains(f.Maps["hosts"], "app.example.com x") {
		t.Errorf("hosts: %q", f.Maps["hosts"])
	}
	hostLine := ""
	for _, ln := range strings.Split(f.Maps["hosts"], "\n") {
		if strings.HasPrefix(ln, "app.example.com ") {
			hostLine = ln
		}
	}
	if !strings.Contains(hostLine, "g") || !strings.Contains(hostLine, "e") {
		t.Errorf("the host is guarded and has an exact route, its flags are %q", hostLine)
	}
	// a rewrite of /old: plen 4, the path without a trailing slash
	if !strings.Contains(f.Maps["rw"], "r-rw 4;%2Fnew%2Fbase\n") {
		t.Errorf("rw: %q", f.Maps["rw"])
	}
	// the address ranges are hex bytes and bits
	if !strings.Contains(f.Maps["addr"], "r-adm 1;0A000000/8,20010DB8000000000000000000000000/32;0A010000/16\n") {
		t.Errorf("addr: %q", f.Maps["addr"])
	}
	// the header record: the default header named by the rule, then the items
	if !strings.Contains(f.Maps["hdr"], "r-hd ,x-frame-options,;sX%2DA=a%20b%3Bc%2Cd%3De%20%22q%22%20%23,aX%2DB=1,rServer%2DTiming\n") {
		t.Errorf("hdr: %q", f.Maps["hdr"])
	}
	if !strings.Contains(f.Maps["ans"], "r-st 410;0;") || !strings.Contains(f.Maps["ans"], "r-rd 301;1;6;") {
		t.Errorf("ans: %q", f.Maps["ans"])
	}
}

// An exact route and a prefix route of one host and path are two routes.
func TestDuplicateCheckKnowsTheMatchKind(t *testing.T) {
	tb := ruleTable()
	tb.Routes = append(tb.Routes, sdk.ProxyRoute{ID: "r-docs", Host: "app.example.com", Path: "/docs", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.8:8080"}}})
	if _, err := parse(tb); err != nil {
		t.Fatalf("exact and prefix of one path: %v", err)
	}
	tb.Routes = append(tb.Routes, sdk.ProxyRoute{ID: "r-docs2", Host: "app.example.com", Path: "/docs", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.9:8080"}}})
	if _, err := parse(tb); err == nil {
		t.Fatal("two prefix routes of one path were accepted")
	}
}

// A rule field the shared check refuses closes the route: no backend, key kept,
// and it is named; a rule the map line cannot hold does the same.
func TestRefusedRuleClosesTheRoute(t *testing.T) {
	tb := ruleTable()
	tb.Routes[len(tb.Routes)-5].Rewrite = "/bad path"
	sp, err := adapter.SplitRules(tb)
	if err != nil || len(sp.Refused) != 1 || sp.Refused[0].ID != "r-rw" {
		t.Fatalf("split: %v %+v", err, sp.Refused)
	}
	m, err := parse(sp.Table)
	if err != nil {
		t.Fatal(err)
	}
	rt := m.Routes["r-rw"]
	if len(rt.Backends) != 0 || rt.Rules.RW != "" {
		t.Errorf("a closed route holds %+v", rt)
	}
	if !strings.Contains(m.text(layout{Root: "/r", Dir: "/r"}, testListeners(), true).Maps["route80"], "app.example.com/old/ r-rw") {
		t.Error("the closed route's key is gone")
	}
	// too large for a line: the route is closed by parse and counted
	big := ruleTable()
	big.Limits.HeaderBytes = minHeaderBytes
	vals := make([][2]string, 0, 4)
	for _, n := range []string{"X-1", "X-2", "X-3", "X-4"} {
		vals = append(vals, [2]string{n, strings.Repeat("!", 2000)}) // 6,000 bytes encoded each
	}
	big.Routes[len(big.Routes)-1].ResponseHeaders = &sdk.ProxyHeaders{Set: vals}
	m = parseSplit(t, big)
	if len(m.Refused) != 1 || m.Refused[0].ID != "r-hd" || m.Refused[0].Field != "rule" || m.ClosedRules != 1 {
		t.Errorf("refused: %+v closed %d", m.Refused, m.ClosedRules)
	}
}

// parse's own second check: a value that is not what pathrule promised never
// reaches a line.
func TestBuildRulesHoldsValuesAgain(t *testing.T) {
	l := testLimits()
	for name, rt := range map[string]sdk.ProxyRoute{
		"header name":  {ResponseHeaders: &sdk.ProxyHeaders{Set: [][2]string{{"X A", "v"}}}},
		"header value": {ResponseHeaders: &sdk.ProxyHeaders{Set: [][2]string{{"X-A", "a\r\nb"}}}},
		"remove name":  {ResponseHeaders: &sdk.ProxyHeaders{Remove: []string{"a\nb"}}},
		"no default":   {NoDefaultHeaders: []string{"X A"}},
		"location":     {Answer: &sdk.ProxyAnswer{Status: 302, Location: "/a b"}},
		"backslash":    {Answer: &sdk.ProxyAnswer{Status: 302, Location: "/a\\b"}},
		"status":       {Answer: &sdk.ProxyAnswer{Status: 99}},
		"rewrite":      {Rewrite: "/a\nb"},
		"range":        {Allow: []string{"10.0.0.0/8 x"}},
	} {
		if _, field, err := buildRules(rt, "/p", l); err == nil || field == "" {
			t.Errorf("%s: accepted (%q)", name, field)
		}
	}
	if got := pct("a b\r\n;,='\"#%\\"); strings.ContainsAny(got, " \r\n;,='\"#\\") {
		t.Errorf("pct leaves a special byte: %q", got)
	}
}

func TestFeaturesAreTheManifests(t *testing.T) {
	want := []string{"exact", "rewrite", "answer", "response_headers", "address", "guard",
		"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout", "weights", "edge", "lock", "console"}
	if !slices.Equal(features, want) {
		t.Errorf("features %v", features)
	}
}

// The order of F9 in the frontends, and what each stage is made of.
func TestFrontendOrderOfARequest(t *testing.T) {
	cfg := frontendsText(t)
	for _, fe := range []string{"frontend fe_http", "frontend fe_https"} {
		i := strings.Index(cfg, fe)
		part := cfg[i:]
		if j := strings.Index(part[1:], "\nfrontend "); j >= 0 {
			part = part[:j+1]
		}
		if j := strings.Index(part, "\nbackend "); j >= 0 {
			part = part[:j]
		}
		order := []string{"set-path", "normalize-uri path-strip-dotdot", "txn.hk", "map_str(/run/p/cfg/m/exact", "map_beg(/run/p/cfg/m/route",
			"txn.ab", "status 404 content-type text/plain string \"unknown host", "podos-(act|tier)", "lua.podos_gate",
			// round 15f-2: address 403, password 401, rate 429, body 413, the rule's answer, busy 503, request headers
			"lua.podos_auth", "status 401", "track-sc2", "status 413", "lua.podos_answer", "track-sc3", "lua.podos_rq", "txn.up", "use_backend"}
		last := -1
		for _, w := range order {
			k := strings.Index(part, w)
			if k < 0 {
				t.Errorf("%s lacks %q", fe, w)
				continue
			}
			if k < last {
				t.Errorf("%s: %q stands before the rule that must come first", fe, w)
			}
			last = k
		}
		if fe == "frontend fe_http" {
			if a, b := strings.Index(part, "redirect code 308"), strings.Index(part, "txn.ab"); a < 0 || a > b {
				t.Errorf("the HTTPS redirect (308) must come before the guarded 400")
			}
		}
	}
}

// rule_routes is "routes with rule fields (adapter.HasRuleFields) minus the
// refused ones", whoever closed them: the shared check or parse.
func TestRuleRoutesIsTheDefinitionOfTheCore(t *testing.T) {
	tb := ruleTable()
	tb.Limits.HeaderBytes = minHeaderBytes
	vals := make([][2]string, 0, 4)
	for _, n := range []string{"X-1", "X-2", "X-3", "X-4"} {
		vals = append(vals, [2]string{n, strings.Repeat("!", 2000)}) // too large for a map line: closed by parse
	}
	one := []sdk.ProxyBackend{{Addr: "10.88.0.9:8080"}}
	tb.Routes = append(tb.Routes,
		sdk.ProxyRoute{ID: "r-big", Host: "app.example.com", Path: "/big", Backends: one, ResponseHeaders: &sdk.ProxyHeaders{Set: vals}},
		sdk.ProxyRoute{ID: "r-plain", Host: "app.example.com", Path: "/plain", Backends: one},
		sdk.ProxyRoute{ID: "r-bad", Host: "app.example.com", Path: "/bad", Backends: one, Rewrite: "no-slash"},
		sdk.ProxyRoute{ID: "r-badx", Host: "app.example.com", Path: "/badx", Exact: true, Backends: one, Rewrite: "no-slash"},
	)
	sp, err := adapter.SplitRules(tb)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parse(sp.Table)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]bool{}
	for _, r := range append(append([]sdk.ProxyRefusedRoute{}, sp.Refused...), m.Refused...) {
		if refused[r.ID] {
			t.Errorf("route %s is named twice", r.ID)
		}
		refused[r.ID] = true
	}
	want := 0
	for _, r := range tb.Routes {
		if adapter.HasRuleFields(r) && !refused[r.ID] {
			want++
		}
	}
	if !refused["r-big"] || !refused["r-bad"] || !refused["r-badx"] || refused["r-plain"] {
		t.Fatalf("refused %v", refused)
	}
	if got := loadedRuleRoutes(sp, m); got != want {
		t.Errorf("rule_routes %d, want %d", got, want)
	}
}
