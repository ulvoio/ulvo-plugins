package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 14g: the allow list of a rule copied to Cloudflare's edge, one custom
// rule per zone (design note stage-14g-webhook-allow.md). The seams that call
// this file are in converge.go, actions.go and plugin.go; the rule's
// description is in edgenames.go.
//
// The rule only adds: the server's own allow stays the wall (G1). Nothing of
// the request reaches an expression as text (G7): a host passes validHost, a
// path holds only pathChars, a range is parsed and printed again. Only a rule
// with exactly allowDescription and the action block is ours, and it is the
// only rule of the zone this file writes (G3, G8).

const (
	// maxExprLen is Cloudflare's limit of an expression.
	maxExprLen    = 4096
	maxPathLen    = 255
	phaseCustom   = "http_request_firewall_custom"
	reasonFull    = "the edge rule is full: this allow list is filtered on the server only"
	reasonNoRules = "no host of the rule is behind Cloudflare in a zone of this token: this allow list is filtered on the server only"
)

// allowMem is what the plugin remembers of the rule between calls (memory
// only): the zones that held our rule, the zones already looked at for a rule
// left by an earlier run, and the last counts for status.
type allowMem struct {
	mu      sync.Mutex
	held    map[string]bool // zone id -> our rule is there
	checked map[string]bool // zone id -> read once in this run
	rules   int             // rules of the last request
	refused int             // of those, refused
	denied  bool            // the last call was refused for the permission
	// unscanned counts the zones past maxScanZones never read: a rule an
	// earlier run left there stays and keeps blocking (status says so).
	unscanned int
}

// allowMems holds one allowMem per plugin: the plugin's struct is not this
// round's file.
var allowMems sync.Map // *plugin -> *allowMem

func (p *plugin) allowMem() *allowMem {
	if m, ok := allowMems.Load(p); ok {
		return m.(*allowMem)
	}
	m, _ := allowMems.LoadOrStore(p, &allowMem{held: map[string]bool{}, checked: map[string]bool{}})
	return m.(*allowMem)
}

// cfRule and cfRuleset are the parts of a ruleset this file reads.
type cfRule struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	Expression  string `json:"expression"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
}

type cfRuleset struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Rules []cfRule `json:"rules"`
}

// entryName is the name the plugin gives the entry point it creates for a zone
// that has none; an empty entry point with this name is ours to delete.
const entryName = "Ulvo custom rules"

// dropEmptyEntry deletes the entry point when it carries our name and holds no
// rule once the removed ones are gone: then it is ours and empty. A ruleset
// with any other rule, or with another name, is never touched.
func (p *plugin) dropEmptyEntry(ctx context.Context, zoneID string, rs *cfRuleset, removed int) error {
	if rs == nil || rs.Name != entryName || len(rs.Rules)-removed > 0 {
		return nil
	}
	if err := p.api.deleteEntry(ctx, zoneID, rs.ID); err != nil && !isStatus(err, 404) {
		return err
	}
	return nil
}

// The Rulesets API of a zone's custom rules.

// customEntry reads the entry point of the zone's custom rules; nil when the
// zone has none yet (404).
func (c *apiClient) customEntry(ctx context.Context, zoneID string) (*cfRuleset, error) {
	env, err := c.call(ctx, "read custom rules", http.MethodGet, "/zones/"+zoneID+"/rulesets/phases/"+phaseCustom+"/entrypoint", nil, nil)
	if err != nil {
		if isStatus(err, 404) {
			return nil, nil
		}
		return nil, err
	}
	var rs cfRuleset
	if err := json.Unmarshal(env.Result, &rs); err != nil {
		return nil, fmt.Errorf("cloudflare read custom rules: the answer is not a ruleset")
	}
	return &rs, nil
}

func ruleBody(expr, desc string) map[string]any {
	return map[string]any{"action": "block", "expression": expr, "description": desc, "enabled": true}
}

// createEntry makes the zone's entry point holding our rule: only for a zone
// that has none (G3).
func (c *apiClient) createEntry(ctx context.Context, zoneID, expr, desc string) error {
	_, err := c.call(ctx, "create custom rules", http.MethodPost, "/zones/"+zoneID+"/rulesets", nil, map[string]any{
		"name": entryName, "kind": "zone", "phase": phaseCustom, "rules": []any{ruleBody(expr, desc)},
	})
	return err
}

func (c *apiClient) deleteEntry(ctx context.Context, zoneID, rulesetID string) error {
	_, err := c.call(ctx, "delete custom rules", http.MethodDelete, "/zones/"+zoneID+"/rulesets/"+rulesetID, nil, nil)
	return err
}

func (c *apiClient) addRule(ctx context.Context, zoneID, rulesetID, expr, desc string) error {
	_, err := c.call(ctx, "add custom rule", http.MethodPost, "/zones/"+zoneID+"/rulesets/"+rulesetID+"/rules", nil, ruleBody(expr, desc))
	return err
}

func (c *apiClient) updateRule(ctx context.Context, zoneID, rulesetID, ruleID, expr, desc string) error {
	_, err := c.call(ctx, "update custom rule", http.MethodPatch, "/zones/"+zoneID+"/rulesets/"+rulesetID+"/rules/"+ruleID, nil, ruleBody(expr, desc))
	return err
}

func (c *apiClient) deleteRule(ctx context.Context, zoneID, rulesetID, ruleID string) error {
	_, err := c.call(ctx, "delete custom rule", http.MethodDelete, "/zones/"+zoneID+"/rulesets/"+rulesetID+"/rules/"+ruleID, nil, nil)
	return err
}

// ownRules are the rules of the entry point that are ours (G8).
func (p *plugin) ownRules(rs *cfRuleset) []cfRule {
	var out []cfRule
	if rs == nil {
		return nil
	}
	for _, r := range rs.Rules {
		if r.Description == p.allowDescription() && r.Action == "block" {
			out = append(out, r)
		}
	}
	return out
}

// The expression, built from validated parts only.

var pathChars = regexp.MustCompile(`^[A-Za-z0-9/._~-]+$`)

// ruleParts are one rule's parts after the checks.
type ruleParts struct {
	path   string   // "/" or "/a/b": no trailing slash but the root's
	exact  bool     // else a prefix
	ranges []string // printed again from netip.Prefix, sorted, no duplicate
}

// checkRule validates one rule's path and ranges; reason is "" when it holds.
// An empty allow would make `not ip.src in {}` block everyone: refused.
func checkRule(r sdk.EdgeRule) (ruleParts, string) {
	var out ruleParts
	if len(r.Allow) == 0 {
		return out, "the rule has no allow list: nothing to copy to the edge"
	}
	if len(r.Allow) > sdk.MaxEdgeRuleRanges {
		return out, fmt.Sprintf("the allow list has more than %d ranges", sdk.MaxEdgeRuleRanges)
	}
	path := r.Path
	if path == "" || len(path) > maxPathLen || path[0] != '/' || !pathChars.MatchString(path) || strings.Contains(path, "//") {
		return out, "the path holds characters the edge copy does not take"
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	seen := map[string]bool{}
	for _, s := range r.Allow {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || pfx.Addr().Is4In6() {
			return out, "a range of the allow list is not an address range"
		}
		pfx = pfx.Masked()
		text := pfx.String()
		if pfx.IsSingleIP() {
			text = pfx.Addr().String()
		}
		if !seen[text] {
			seen[text] = true
			out.ranges = append(out.ranges, text)
		}
	}
	sort.Strings(out.ranges)
	out.path, out.exact = path, r.Exact
	return out, ""
}

// clause is one rule's text in one zone. head is the part before the ranges:
// a clause whose head is in the rule already keeps its place.
type clause struct {
	id, project string
	head, text  string
	// withPending is set when the clause names a host answered pending (the
	// API failed on its record): it is kept only when the zone's rule holds
	// it already ("API silent: the rule stays"); else carried is used, the
	// clause of the carried hosts alone (nil: none).
	withPending bool
	carried     *clause
}

// keepsPending resolves the clauses that name a pending host against the
// rule in the zone (review row 22): ok is false when the clause is to go.
func (c clause) keepsPending(existing string) (clause, bool) {
	if !c.withPending || strings.Contains(existing, c.head+" and not ip.src in {") {
		return c, true
	}
	if c.carried == nil {
		return clause{}, false
	}
	return *c.carried, true
}

func quoteList(items []string) string {
	var b strings.Builder
	for i, s := range items {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(`"` + s + `"`)
	}
	return b.String()
}

// buildClause makes the clause of a checked rule for the validated hosts of
// one zone (sorted, no duplicate, never empty). A prefix rule matches the path
// itself and what lies under it, like the proxy; a prefix of the root matches
// the whole host. The edge matches narrower than or equal to the proxy:
// Cloudflare keeps the case of the path and compares host names without it,
// so a request in another case passes the edge and meets the proxy's rule.
func buildClause(id, project string, hosts []string, rp ruleParts) clause {
	head := "(http.host in {" + quoteList(hosts) + "}"
	switch {
	case rp.exact:
		head += ` and http.request.uri.path eq "` + rp.path + `"`
	case rp.path != "/":
		head += ` and (http.request.uri.path eq "` + rp.path + `" or starts_with(http.request.uri.path, "` + rp.path + `/"))`
	}
	return clause{id: id, project: project, head: head, text: head + " and not ip.src in {" + strings.Join(rp.ranges, " ") + "})"}
}

func joinClauses(cs []clause) string {
	texts := make([]string, len(cs))
	for i, c := range cs {
		texts[i] = c.text
	}
	return strings.Join(texts, " or ")
}

// chooseClauses picks the clauses that fit one expression (review 2, fair
// turns). The clauses already in the rule keep their place and come first, the
// unchanged ones before those whose ranges changed; new clauses are added one
// project at a time in turns. A clause that does not fit is dropped (its rule
// stays on the server only). The same input gives the same order, so a
// converge with nothing new writes nothing.
func chooseClauses(existing string, cands []clause) (chosen, dropped []clause) {
	size := -4 // the join's " or " is counted with each clause
	fits := func(c clause) bool { return size+4+len(c.text) <= maxExprLen }
	add := func(c clause) { chosen, size = append(chosen, c), size+4+len(c.text) }

	type kept struct {
		c    clause
		tier int
		at   int
	}
	var old []kept
	byProject := map[string][]clause{}
	for _, c := range cands {
		at := strings.Index(existing, c.head)
		switch {
		case existing != "" && strings.Contains(existing, c.text):
			old = append(old, kept{c, 0, strings.Index(existing, c.text)})
		case existing != "" && at >= 0:
			old = append(old, kept{c, 1, at})
		default:
			byProject[c.project] = append(byProject[c.project], c)
		}
	}
	sort.SliceStable(old, func(i, j int) bool {
		if old[i].tier != old[j].tier {
			return old[i].tier < old[j].tier
		}
		return old[i].at < old[j].at
	})
	for _, k := range old {
		if fits(k.c) {
			add(k.c)
		} else {
			dropped = append(dropped, k.c)
		}
	}
	projects := make([]string, 0, len(byProject))
	for name := range byProject {
		projects = append(projects, name)
	}
	sort.Strings(projects)
	for left := len(projects); left > 0; {
		left = 0
		for _, name := range projects {
			list := byProject[name]
			if len(list) == 0 {
				continue
			}
			c := list[0]
			byProject[name] = list[1:]
			if fits(c) {
				add(c)
			} else {
				dropped = append(dropped, c)
			}
			if len(byProject[name]) > 0 {
				left++
			}
		}
	}
	return chosen, dropped
}

// zoneWork is what one zone is to hold.
type zoneWork struct {
	zone    zone
	clauses []clause
}

// convergeEdgeAllow makes each zone's rule hold the request's rules and sets
// res.Rules, one answer per asked ID. It runs under p.mu.
func (p *plugin) convergeEdgeAllow(ctx context.Context, r sdk.EdgeRequest, res *sdk.EdgeResponse) {
	mem := p.allowMem()
	mem.mu.Lock()
	defer mem.mu.Unlock()
	if len(r.Rules) == 0 && len(mem.held) == 0 && len(mem.checked) > 0 {
		// At rest: nothing to write and nothing held; the counts of an
		// earlier converge no longer describe anything.
		mem.rules, mem.refused = 0, 0
		return
	}
	state := map[string]string{} // rule id -> the first reason it is refused
	refuse := func(id, why string) {
		if _, bad := state[id]; !bad {
			state[id] = why
		}
	}
	finish := func() {
		mem.rules, mem.refused = len(r.Rules), 0
		for _, rule := range r.Rules {
			ans := sdk.EdgeRuleAnswer{ID: rule.ID, State: sdk.RuleOn}
			if why, bad := state[rule.ID]; bad {
				ans.State, ans.Error = sdk.RuleRefused, clean(why, p.token)
				mem.refused++
			}
			res.Rules = append(res.Rules, ans)
		}
	}
	refuseAll := func(why string) {
		for _, rule := range r.Rules {
			refuse(rule.ID, why)
		}
		finish()
	}
	if p.api == nil {
		refuseAll("this run has no token: connect again")
		return
	}
	zones, err := p.tokenZones(ctx, false)
	if err != nil {
		refuseAll("the zones cannot be read: " + err.Error())
		return
	}
	// The hosts Cloudflare carries now: the converge's own answers.
	carried, pending := map[string]bool{}, map[string]bool{}
	for _, a := range res.Hosts {
		switch a.Kind {
		case sdk.EdgeKindEdge, sdk.EdgeKindProxied:
			carried[lower(a.Host)] = true
		case sdk.EdgeKindPending:
			pending[lower(a.Host)] = true
		}
	}
	work := map[string]*zoneWork{}
	ids := map[string]bool{}
	for i, rule := range r.Rules {
		switch {
		case ids[rule.ID] || rule.ID == "":
			refuse(rule.ID, "the rule's id is empty or used twice")
			continue
		case i >= sdk.MaxEdgeRules:
			refuse(rule.ID, fmt.Sprintf("more than %d rules: this allow list is filtered on the server only", sdk.MaxEdgeRules))
			continue
		}
		ids[rule.ID] = true
		rp, why := checkRule(rule)
		if why == "" && len(rule.Hosts) > sdk.MaxEdgeRuleHosts {
			why = fmt.Sprintf("the rule names more than %d hosts", sdk.MaxEdgeRuleHosts)
		}
		if why != "" {
			refuse(rule.ID, why)
			continue
		}
		perZone, carriedIn := map[string][]string{}, map[string][]string{}
		for _, h := range rule.Hosts {
			h = lower(strings.TrimSpace(h))
			if !validHost(h) || !carried[h] && !pending[h] {
				continue
			}
			if z, _ := zoneOf(h, zones); z != nil {
				perZone[z.ID] = appendUnique(perZone[z.ID], h)
				if carried[h] {
					carriedIn[z.ID] = appendUnique(carriedIn[z.ID], h)
				}
			}
		}
		if len(perZone) == 0 {
			refuse(rule.ID, reasonNoRules)
			continue
		}
		for zid, hosts := range perZone {
			sort.Strings(hosts)
			c := buildClause(rule.ID, rule.Project, hosts, rp)
			if only := carriedIn[zid]; len(only) < len(hosts) {
				c.withPending = true
				if len(only) > 0 {
					sort.Strings(only)
					alt := buildClause(rule.ID, rule.Project, only, rp)
					c.carried = &alt
				}
			}
			w := work[zid]
			if w == nil {
				w = &zoneWork{}
				for _, z := range zones {
					if z.ID == zid {
						w.zone = z
					}
				}
				work[zid] = w
			}
			w.clauses = append(w.clauses, c)
		}
	}
	// The zones to look at: those that are to hold a clause, those that hold
	// our rule, and (once in a run) the others, for a rule an earlier run left.
	visit := map[string]zone{}
	for zid, w := range work {
		visit[zid] = w.zone
	}
	mem.unscanned = 0
	for i, z := range zones {
		if mem.held[z.ID] || (!mem.checked[z.ID] && i < maxScanZones) {
			visit[z.ID] = z
		} else if _, now := work[z.ID]; !now && !mem.checked[z.ID] {
			mem.unscanned++
		}
	}
	order := make([]string, 0, len(visit))
	for zid := range visit {
		order = append(order, zid)
	}
	sort.Strings(order)
	mem.denied = false
	for _, zid := range order {
		w := work[zid]
		if w == nil {
			w = &zoneWork{zone: visit[zid]}
		}
		p.syncZone(ctx, mem, w, refuse)
	}
	finish()
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// syncZone makes one zone's entry point hold the clauses in our one rule. A
// zone with no clause and no rule of ours is only marked as looked at. refuse
// is called for each clause that stays on the server only.
func (p *plugin) syncZone(ctx context.Context, mem *allowMem, w *zoneWork, refuse func(id, why string)) {
	z := w.zone
	refuseZone := func(why string) {
		for _, c := range w.clauses {
			refuse(c.id, why)
		}
	}
	rs, err := p.api.customEntry(ctx, z.ID)
	if err != nil {
		if forbidden(err) {
			mem.denied = mem.denied || len(w.clauses) > 0
			refuseZone("the token lacks the permission " + permZoneWAF)
			if !mem.held[z.ID] {
				mem.checked[z.ID] = true
			}
			return
		}
		refuseZone("the zone's custom rules cannot be read: " + err.Error())
		return
	}
	ours := p.ownRules(rs)
	mem.checked[z.ID] = true
	if len(ours) > 0 {
		mem.held[z.ID] = true
	} else {
		delete(mem.held, z.ID)
	}
	existing := ""
	if len(ours) > 0 {
		existing = ours[0].Expression
	}
	cands := make([]clause, 0, len(w.clauses))
	for _, c := range w.clauses {
		if k, ok := c.keepsPending(existing); ok {
			cands = append(cands, k)
		} else {
			refuse(c.id, reasonNoRules)
		}
	}
	chosen, dropped := chooseClauses(existing, cands)
	for _, c := range dropped {
		refuse(c.id, reasonFull)
	}
	expr := joinClauses(chosen)
	write := func(err error) bool {
		if err == nil {
			return true
		}
		why := "Cloudflare did not take the rule: " + err.Error()
		switch {
		case forbidden(err):
			mem.denied = true
			why = "the token lacks the permission " + permZoneWAF
		case len(ours) == 0 && isStatus(err, 400):
			why = "the zone has no room for another custom rule (the Free plan holds 5), or Cloudflare refused the rule: " + err.Error()
		}
		for _, c := range chosen {
			refuse(c.id, why)
		}
		return false
	}
	switch {
	case len(chosen) == 0:
		// The last clause is gone: so is the rule (and a second one of ours).
		for _, r := range ours {
			if err := p.api.deleteRule(ctx, z.ID, rs.ID, r.ID); err != nil && !isStatus(err, 404) {
				if forbidden(err) {
					mem.denied = true
				}
				return // still held; the next converge tries again
			}
		}
		delete(mem.held, z.ID)
		_ = p.dropEmptyEntry(ctx, z.ID, rs, len(ours))
	case len(ours) == 0 && rs == nil:
		if write(p.api.createEntry(ctx, z.ID, expr, p.allowDescription())) {
			mem.held[z.ID] = true
		}
	case len(ours) == 0:
		if write(p.api.addRule(ctx, z.ID, rs.ID, expr, p.allowDescription())) {
			mem.held[z.ID] = true
		}
	default:
		for _, extra := range ours[1:] {
			_ = p.api.deleteRule(ctx, z.ID, rs.ID, extra.ID)
		}
		if ours[0].Expression != expr || (ours[0].Enabled != nil && !*ours[0].Enabled) {
			write(p.api.updateRule(ctx, z.ID, rs.ID, ours[0].ID, expr, p.allowDescription()))
		}
	}
}

// removeEdgeAllow deletes the rule with allowDescription in every zone
// (disconnect); it returns what stays at Cloudflare.
func (p *plugin) removeEdgeAllow(ctx context.Context, out sdk.LineWriter) (stays []string) {
	if p.api == nil {
		return nil
	}
	mem := p.allowMem()
	mem.mu.Lock()
	defer mem.mu.Unlock()
	zones, err := p.tokenZones(ctx, false)
	if err != nil {
		if len(mem.held) > 0 {
			stays = append(stays, "the edge rules (the zones cannot be read)")
			_ = p.say(out, "stays: the edge rules (the zones cannot be read: %s)", clean(err.Error(), p.token))
		}
		return stays
	}
	unscanned := 0
	for i, z := range zones {
		if i >= maxScanZones && !mem.held[z.ID] {
			unscanned++
			continue // a zone past the 50th is read only when it holds our rule
		}
		rs, err := p.api.customEntry(ctx, z.ID)
		if err != nil {
			if !forbidden(err) || mem.held[z.ID] {
				stays = append(stays, "the edge rule in "+z.Name)
				_ = p.say(out, "stays: the edge rule in %s (%s)", z.Name, clean(err.Error(), p.token))
			}
			continue
		}
		removed := 0
		for _, r := range p.ownRules(rs) {
			if err := p.api.deleteRule(ctx, z.ID, rs.ID, r.ID); err != nil && !isStatus(err, 404) {
				stays = append(stays, "the edge rule in "+z.Name)
				_ = p.say(out, "stays: the edge rule in %s (%s)", z.Name, clean(err.Error(), p.token))
				continue
			}
			removed++
			_ = p.say(out, "edge rule removed in %s", z.Name)
		}
		if rs != nil && rs.Name == entryName && len(rs.Rules)-removed == 0 {
			if err := p.dropEmptyEntry(ctx, z.ID, rs, removed); err != nil {
				stays = append(stays, "the empty rule set "+entryName+" in "+z.Name)
				_ = p.say(out, "stays: the empty rule set %q in %s (%s)", entryName, z.Name, clean(err.Error(), p.token))
			} else {
				_ = p.say(out, "empty rule set %q removed in %s", entryName, z.Name)
			}
		}
		delete(mem.held, z.ID)
	}
	if unscanned > 0 {
		note := fmt.Sprintf("an edge rule an earlier run left may stay in the %d zone(s) past the %dth, not read", unscanned, maxScanZones)
		stays = append(stays, note)
		_ = p.say(out, "stays: %s", note)
	}
	return stays
}

// statusEdgeAllow writes the rules' lines of the action status.
func (p *plugin) statusEdgeAllow(out sdk.LineWriter) {
	mem := p.allowMem()
	mem.mu.Lock()
	rules, refused, held, denied, unscanned := mem.rules, mem.refused, 0, mem.denied, mem.unscanned
	for _, h := range mem.held {
		if h {
			held++
		}
	}
	mem.mu.Unlock()
	if rules == 0 && held == 0 && !denied {
		return
	}
	_ = p.say(out, "edge allow rules: %d asked, %d refused, our rule in %d zone(s)", rules, refused, held)
	if denied {
		_ = p.say(out, "permission missing: %s", permZoneWAF)
	}
	if unscanned > 0 {
		_ = p.say(out, "not read: %d zone(s) past the %dth; a rule an earlier run left there stays and keeps blocking", unscanned, maxScanZones)
	}
}

var allowDescPattern = regexp.MustCompile(`^ulvo-[0-9a-f]{32}-.*-allow$`)

// leftoverEdgeAllow lists rules described "ulvo-<another server id>-...-allow".
func (p *plugin) leftoverEdgeAllow(ctx context.Context, zones []zone, say func(format string, a ...any)) {
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		rs, err := p.api.customEntry(ctx, z.ID)
		if err != nil || rs == nil {
			continue
		}
		for _, r := range rs.Rules {
			if allowDescPattern.MatchString(r.Description) && !strings.HasPrefix(r.Description, "ulvo-"+p.serverID+"-") {
				say("leftover edge rule of another server id: %s in %s; not removed", r.Description, z.Name)
			}
		}
	}
}
