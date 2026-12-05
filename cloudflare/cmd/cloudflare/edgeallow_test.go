package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

func mustParts(t *testing.T, r sdk.EdgeRule) ruleParts {
	t.Helper()
	rp, why := checkRule(r)
	if why != "" {
		t.Fatalf("checkRule(%+v): %s", r, why)
	}
	return rp
}

func TestEdgeAllowGoldenExpression(t *testing.T) {
	prefix := sdk.EdgeRule{ID: "a", Project: "shop", Path: "/hooks/stripe", Allow: []string{"3.18.12.63/32", "3.130.192.231/32"}}
	exact := sdk.EdgeRule{ID: "b", Project: "shop", Path: "/ping", Exact: true, Allow: []string{"2001:db8::/32", "10.1.2.3/8", "10.1.2.3/8"}}
	root := sdk.EdgeRule{ID: "c", Project: "shop", Path: "/", Allow: []string{"192.0.2.0/24"}}
	cs := []clause{
		buildClause("a", "shop", []string{"api.example.com", "api2.example.com"}, mustParts(t, prefix)),
		buildClause("b", "shop", []string{"api.example.com"}, mustParts(t, exact)),
		buildClause("c", "shop", []string{"x.example.com"}, mustParts(t, root)),
	}
	want := `(http.host in {"api.example.com" "api2.example.com"} and (http.request.uri.path eq "/hooks/stripe" or starts_with(http.request.uri.path, "/hooks/stripe/")) and not ip.src in {3.130.192.231 3.18.12.63})` +
		` or (http.host in {"api.example.com"} and http.request.uri.path eq "/ping" and not ip.src in {10.0.0.0/8 2001:db8::/32})` +
		` or (http.host in {"x.example.com"} and not ip.src in {192.0.2.0/24})`
	if got := joinClauses(cs); got != want {
		t.Fatalf("expression:\n got %s\nwant %s", got, want)
	}
}

func TestEdgeAllowNothingUnparsedReachesTheExpression(t *testing.T) {
	bad := []sdk.EdgeRule{
		{Path: `/x" or true or "`, Allow: []string{"10.0.0.0/8"}},
		{Path: "/x y", Allow: []string{"10.0.0.0/8"}},
		{Path: "/x%2f", Allow: []string{"10.0.0.0/8"}},
		{Path: "/a//b", Allow: []string{"10.0.0.0/8"}},
		{Path: "x", Allow: []string{"10.0.0.0/8"}},
		{Path: "", Allow: []string{"10.0.0.0/8"}},
		{Path: "/x\n", Allow: []string{"10.0.0.0/8"}},
		{Path: "/x", Allow: []string{"10.0.0.0/8} or true or {1.1.1.1"}},
		{Path: "/x", Allow: []string{"not-an-address"}},
		{Path: "/x", Allow: []string{"::ffff:10.0.0.1/128"}},
		{Path: "/x", Allow: []string{}},
		{Path: "/x", Allow: nil},
		{Path: "/x", Allow: make([]string, sdk.MaxEdgeRuleRanges+1)},
		{Path: "/" + strings.Repeat("a", 300), Allow: []string{"10.0.0.0/8"}},
	}
	for i, r := range bad {
		if _, why := checkRule(r); why == "" {
			t.Errorf("case %d: %+v was accepted", i, r)
		}
	}
	// A hostile host never makes a clause: the plugin drops it with validHost.
	for _, h := range []string{`a" or true or "b.example.com`, "*.example.com", "a b.example.com", "a.example.com}", "a.exa\nmple.com", `a\".example.com`} {
		if validHost(lower(strings.TrimSpace(h))) {
			t.Errorf("host %q passes validHost", h)
		}
	}
}

func clauseOf(id, project, host, path string) clause {
	rp, why := checkRule(sdk.EdgeRule{Path: path, Allow: []string{"10.0.0.0/8"}})
	if why != "" {
		panic(why)
	}
	return buildClause(id, project, []string{host}, rp)
}

func TestEdgeAllowFairTurnsAtTheLengthLimit(t *testing.T) {
	// Each clause is padded by a long host so that about 40 fit the limit.
	mk := func(project string, n int) []clause {
		var out []clause
		for i := 0; i < n; i++ {
			host := fmt.Sprintf("%s%02d.%s.example.com", project, i, strings.Repeat("x", 40))
			out = append(out, clauseOf(fmt.Sprintf("%s%d", project, i), project, host, "/hook"))
		}
		return out
	}
	a, b := mk("a", 60), mk("b", 60)
	all := append(append([]clause{}, a...), b...)
	chosen, dropped := chooseClauses("", all)
	if got := len(joinClauses(chosen)); got > maxExprLen {
		t.Fatalf("expression of %d characters", got)
	}
	var na, nb int
	for _, c := range chosen {
		if c.project == "a" {
			na++
		} else {
			nb++
		}
	}
	if na == 0 || nb == 0 || na-nb > 1 || nb-na > 1 {
		t.Fatalf("turns are not fair: a=%d b=%d", na, nb)
	}
	if len(chosen)+len(dropped) != len(all) {
		t.Fatalf("%d chosen + %d dropped != %d", len(chosen), len(dropped), len(all))
	}
	// The rule in force holds only project b's clauses (full): project a's
	// new clauses can never push them out, and a second pass changes nothing.
	existing := joinClauses(chosen)
	again, _ := chooseClauses(existing, append(append([]clause{}, mk("c", 60)...), chosen...))
	if joinClauses(again[:len(chosen)]) != existing {
		t.Fatal("a clause already in the rule lost its place to a new one")
	}
	if joinClauses(again) != existing {
		t.Fatal("the rule was full, yet new clauses were added")
	}
	for _, c := range chosen {
		found := false
		for _, d := range again {
			if d.id == c.id {
				found = true
			}
		}
		if !found {
			t.Fatalf("existing clause %s pushed out", c.id)
		}
	}
}

func TestEdgeAllowOneProjectCannotPushAnotherOut(t *testing.T) {
	var b []clause
	for i := 0; i < 20; i++ {
		b = append(b, clauseOf(fmt.Sprintf("b%d", i), "b", fmt.Sprintf("b%d.%s.example.com", i, strings.Repeat("y", 50)), "/h"))
	}
	existing := joinClauses(b)
	var a []clause
	for i := 0; i < 200; i++ {
		a = append(a, clauseOf(fmt.Sprintf("a%d", i), "a", fmt.Sprintf("a%d.%s.example.com", i, strings.Repeat("x", 50)), "/h"))
	}
	chosen, _ := chooseClauses(existing, append(append([]clause{}, a...), b...))
	have := map[string]bool{}
	for _, c := range chosen {
		have[c.id] = true
	}
	for _, c := range b {
		if !have[c.id] {
			t.Fatalf("clause %s of project b was pushed out by project a", c.id)
		}
	}
	if len(joinClauses(chosen)) > maxExprLen {
		t.Fatal("over the limit")
	}
}

// The end to end: the real plugin against fakecf, tunnel off (the records are
// proxied after two calls).
func edgeAllowEnv(t *testing.T) *env {
	t.Helper()
	e := offEnv(t, "example.com", "other.org")
	e.fake.AddRule("example.com", fakecf.Rule{Action: "challenge", Expression: `(ip.src eq 192.0.2.1)`, Description: "mine", Enabled: true})
	e.fake.AddRule("example.com", fakecf.Rule{Action: "block", Expression: `(ip.src eq 192.0.2.2)`, Description: "ulvo-" + testServerID + "-project-shop-allow-not", Enabled: true})
	return e
}

func (e *env) convergeRules(rules []sdk.EdgeRule, hosts ...string) sdk.EdgeResponse {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID, Address: serverAddr, Rules: rules}
	for _, h := range hosts {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"})
	}
	var res sdk.EdgeResponse
	for i := 0; i < 2; i++ { // the first call makes the records
		var err error
		if res, err = e.core.EdgeConverge(context.Background(), req); err != nil {
			e.t.Fatalf("converge: %v", err)
		}
	}
	return res
}

func ours(e *env, zone string) []fakecf.Rule {
	var out []fakecf.Rule
	rules, _ := e.fake.Rules(zone)
	for _, r := range rules {
		if r.Description == "ulvo-"+testServerID+"-project-shop-allow" {
			out = append(out, r)
		}
	}
	return out
}

func TestEdgeAllowEndToEnd(t *testing.T) {
	e := edgeAllowEnv(t)
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/hooks/stripe", Allow: []string{"3.18.12.63/32"}}
	res := e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if len(res.Rules) != 1 || res.Rules[0].State != sdk.RuleOn {
		t.Fatalf("answers: %+v", res.Rules)
	}
	rules, _ := e.fake.Rules("example.com")
	if len(rules) != 3 || rules[0].Description != "mine" || rules[1].Description != "ulvo-"+testServerID+"-project-shop-allow-not" {
		t.Fatalf("the person's rules were changed or reordered: %+v", rules)
	}
	mine := ours(e, "example.com")
	if len(mine) != 1 || mine[0].Action != "block" || !mine[0].Enabled ||
		mine[0].Expression != `(http.host in {"api.example.com"} and (http.request.uri.path eq "/hooks/stripe" or starts_with(http.request.uri.path, "/hooks/stripe/")) and not ip.src in {3.18.12.63})` {
		t.Fatalf("our rule: %+v", mine)
	}
	// Nothing in the other zone: it has no entry point and none is made.
	if _, ok := e.fake.Rules("other.org"); ok {
		t.Fatal("an entry point was made in a zone with no clause")
	}
	// Another converge writes nothing.
	e.fake.ResetCalls()
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	for _, c := range e.fake.Calls() {
		if strings.Contains(c.Path, "/rulesets") && c.Method != "GET" {
			t.Fatalf("a quiet converge wrote: %+v", c)
		}
	}
	// A second rule joins; the first keeps its place.
	hook2 := sdk.EdgeRule{ID: "r2", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/ping", Exact: true, Allow: []string{"198.51.100.0/24"}}
	res = e.convergeRules([]sdk.EdgeRule{hook2, hook}, "api.example.com")
	if res.Rules[0].State != sdk.RuleOn || res.Rules[1].State != sdk.RuleOn {
		t.Fatalf("answers: %+v", res.Rules)
	}
	if got := ours(e, "example.com")[0].Expression; !strings.HasPrefix(got, mine[0].Expression+" or ") || !strings.Contains(got, `eq "/ping"`) {
		t.Fatalf("expression: %s", got)
	}
	// A rule with no allow list is refused and never sent; an unknown host too.
	res = e.convergeRules([]sdk.EdgeRule{hook, {ID: "r3", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/x"},
		{ID: "r4", Project: "shop", Hosts: []string{"gone.example.com"}, Path: "/y", Allow: []string{"10.0.0.0/8"}}}, "api.example.com")
	if res.Rules[0].State != sdk.RuleOn || res.Rules[1].State != sdk.RuleRefused || res.Rules[2].State != sdk.RuleRefused {
		t.Fatalf("answers: %+v", res.Rules)
	}
	if got := ours(e, "example.com")[0].Expression; strings.Contains(got, "ping") || strings.Contains(got, "not ip.src in {}") {
		t.Fatalf("expression after the removal of /ping: %s", got)
	}
	// The key removed: the last clause removes the rule; the others stay.
	res = e.convergeRules(nil, "api.example.com")
	if len(res.Rules) != 0 || len(ours(e, "example.com")) != 0 {
		t.Fatalf("our rule stays: %+v", ours(e, "example.com"))
	}
	if rules, _ := e.fake.Rules("example.com"); len(rules) != 2 {
		t.Fatalf("the person's rules: %+v", rules)
	}
}

func TestEdgeAllowRuleDeletedByHandIsPutBackAndEditedOneIsFixed(t *testing.T) {
	e := edgeAllowEnv(t)
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/hooks/stripe", Exact: true, Allow: []string{"3.18.12.63/32"}}
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	id := ours(e, "example.com")[0].ID
	e.fake.EditRule("example.com", id, func(r *fakecf.Rule) { r.Expression = "true"; r.Enabled = false })
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if got := ours(e, "example.com"); len(got) != 1 || got[0].Expression == "true" || !got[0].Enabled {
		t.Fatalf("the edited rule was not put right: %+v", got)
	}
	e.fake.DeleteRule("example.com", id)
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if len(ours(e, "example.com")) != 1 {
		t.Fatal("the deleted rule was not put back")
	}
}

func TestEdgeAllowFreePlanHasNoRoom(t *testing.T) {
	e := offEnv(t)
	for i := 0; i < 5; i++ {
		e.fake.AddRule("example.com", fakecf.Rule{Action: "block", Expression: "false", Description: fmt.Sprint("p", i), Enabled: true})
	}
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/h", Allow: []string{"10.0.0.0/8"}}
	res := e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if res.Rules[0].State != sdk.RuleRefused || !strings.Contains(res.Rules[0].Error, "no room") {
		t.Fatalf("answer: %+v", res.Rules[0])
	}
	if rules, _ := e.fake.Rules("example.com"); len(rules) != 5 {
		t.Fatalf("rules: %+v", rules)
	}
}

func TestEdgeAllowWithoutThePermissionIsRefusedWithItsName(t *testing.T) {
	e := edgeAllowEnv(t)
	e.fake.Deny(fakecf.PermWAF, true)
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/h", Allow: []string{"10.0.0.0/8"}}
	res := e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if res.Rules[0].State != sdk.RuleRefused || !strings.Contains(res.Rules[0].Error, permZoneWAF) {
		t.Fatalf("answer: %+v", res.Rules[0])
	}
}

func TestEdgeAllowAnotherConnectionsRuleIsNotTouched(t *testing.T) {
	e := edgeAllowEnv(t)
	other := "ulvo-" + testServerID + "-project-other-allow"
	e.fake.AddRule("example.com", fakecf.Rule{Action: "block", Expression: `(ip.src eq 192.0.2.9)`, Description: other, Enabled: true})
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/h", Allow: []string{"10.0.0.0/8"}}
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	e.convergeRules(nil, "api.example.com")
	rules, _ := e.fake.Rules("example.com")
	found := false
	for _, r := range rules {
		if r.Description == other && r.Expression == `(ip.src eq 192.0.2.9)` {
			found = true
		}
	}
	if !found || len(rules) != 3 {
		t.Fatalf("rules: %+v", rules)
	}
}

func TestEdgeAllowDisconnectRemovesOursOnlyAndLeftoversAreReported(t *testing.T) {
	e := edgeAllowEnv(t)
	e.fake.AddRule("other.org", fakecf.Rule{Action: "block", Expression: "false", Description: "ulvo-" + otherServer + "-default-allow", Enabled: true})
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/h", Allow: []string{"10.0.0.0/8"}}
	e.convergeRules([]sdk.EdgeRule{hook}, "api.example.com")
	if _, _, err := e.action("connect"); err != nil {
		t.Logf("connect: %v", err) // the tunnel is off: connect only checks the token
	}
	lines, _, _ := e.action("status")
	if !strings.Contains(strings.Join(lines, "\n"), "edge allow rules: 1 asked, 0 refused, our rule in 1 zone") {
		t.Fatalf("status: %v", lines)
	}
	lines, _, _ = e.action("disconnect")
	t.Log(strings.Join(lines, "\n"))
	if len(ours(e, "example.com")) != 0 {
		t.Fatal("our rule stays after disconnect")
	}
	if rules, _ := e.fake.Rules("example.com"); len(rules) != 2 {
		t.Fatalf("the person's rules: %+v", rules)
	}
	if rules, _ := e.fake.Rules("other.org"); len(rules) != 1 {
		t.Fatalf("another server's rule: %+v", rules)
	}
}

func TestEdgeAllowLeftoverOfAnotherServerIsReported(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.AddZone("other.org", "acct1")
	e.fake.AddRule("other.org", fakecf.Rule{Action: "block", Expression: "false", Description: "ulvo-" + otherServer + "-default-allow", Enabled: true})
	lines, _, err := e.action("connect")
	if err != nil {
		t.Logf("connect: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "leftover edge rule of another server id: ulvo-"+otherServer+"-default-allow in other.org") {
		t.Fatalf("lines: %v", lines)
	}
}

// convergeWithAnswers runs the rule part of a converge with the host answers
// given (a host the API failed on is answered pending, records.go).
func (e *env) convergeWithAnswers(rules []sdk.EdgeRule, answers map[string]string) sdk.EdgeResponse {
	e.t.Helper()
	res := sdk.EdgeResponse{}
	for h, kind := range answers {
		res.Hosts = append(res.Hosts, sdk.EdgeAnswer{Host: h, Kind: kind})
	}
	e.p.convergeEdgeAllow(context.Background(), sdk.EdgeRequest{ServerID: testServerID, Address: serverAddr, Rules: rules}, &res)
	return res
}

func TestEdgeAllowPendingHostKeepsItsClause(t *testing.T) {
	e := edgeAllowEnv(t)
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/hooks/stripe", Allow: []string{"3.18.12.63/32"}}
	both := sdk.EdgeRule{ID: "r2", Project: "shop", Hosts: []string{"api.example.com", "api2.example.com"}, Path: "/ping", Exact: true, Allow: []string{"10.0.0.0/8"}}
	e.convergeRules([]sdk.EdgeRule{hook, both}, "api.example.com", "api2.example.com")
	before := ours(e, "example.com")
	if len(before) != 1 || !strings.Contains(before[0].Expression, `"api.example.com" "api2.example.com"`) {
		t.Fatalf("our rule: %+v", before)
	}
	// The API is silent on api.example.com's record: its clauses stay as they are.
	e.fake.ResetCalls()
	res := e.convergeWithAnswers([]sdk.EdgeRule{hook, both}, map[string]string{"api.example.com": sdk.EdgeKindPending, "api2.example.com": sdk.EdgeKindProxied})
	for _, a := range res.Rules {
		if a.State != sdk.RuleOn {
			t.Fatalf("answers: %+v", res.Rules)
		}
	}
	if got := ours(e, "example.com"); len(got) != 1 || got[0].Expression != before[0].Expression {
		t.Fatalf("the rule was rewritten for a pending host: %+v", got)
	}
	for _, c := range e.fake.Calls() {
		if strings.Contains(c.Path, "/rulesets") && c.Method != "GET" {
			t.Fatalf("a write for a pending host: %+v", c)
		}
	}
	// A new clause for a pending host is not added: its record is not there.
	fresh := sdk.EdgeRule{ID: "r3", Project: "shop", Hosts: []string{"api.example.com"}, Path: "/new", Allow: []string{"10.0.0.0/8"}}
	res = e.convergeWithAnswers([]sdk.EdgeRule{hook, both, fresh}, map[string]string{"api.example.com": sdk.EdgeKindPending, "api2.example.com": sdk.EdgeKindProxied})
	if res.Rules[2].State != sdk.RuleRefused || strings.Contains(ours(e, "example.com")[0].Expression, "/new") {
		t.Fatalf("a pending host's new clause: %+v %s", res.Rules, ours(e, "example.com")[0].Expression)
	}
	if got := ours(e, "example.com")[0].Expression; got != before[0].Expression {
		t.Fatalf("expression changed: %s", got)
	}
}

func TestEdgeAllowDisconnectReachesAHeldZonePastTheFiftieth(t *testing.T) {
	var zones []string
	for i := 0; i <= maxScanZones; i++ {
		zones = append(zones, fmt.Sprintf("a%02d.org", i))
	}
	e := offEnv(t, append(zones, "zz.org")...)
	hook := sdk.EdgeRule{ID: "r1", Project: "shop", Hosts: []string{"api.zz.org"}, Path: "/h", Allow: []string{"10.0.0.0/8"}}
	// The records' part is skipped: it reads the first 50 zones only.
	res := e.convergeWithAnswers([]sdk.EdgeRule{hook}, map[string]string{"api.zz.org": sdk.EdgeKindProxied})
	if res.Rules[0].State != sdk.RuleOn || len(ours(e, "zz.org")) != 1 {
		t.Fatalf("answers %+v, rule %+v", res.Rules, ours(e, "zz.org"))
	}
	lines, _, _ := e.action("status")
	if !strings.Contains(strings.Join(lines, "\n"), "not read: 1 zone(s) past the 50th") {
		t.Fatalf("status: %v", lines)
	}
	lines, _, _ = e.action("disconnect")
	text := strings.Join(lines, "\n")
	if len(ours(e, "zz.org")) != 0 || !strings.Contains(text, "edge rule removed in zz.org") {
		t.Fatalf("the rule in the zone past the 50th stays: %s", text)
	}
	if !strings.Contains(text, "may stay in the 1 zone(s) past the 50th") {
		t.Fatalf("the unread zone is not listed: %s", text)
	}
}
