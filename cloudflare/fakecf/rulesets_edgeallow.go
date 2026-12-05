package fakecf

import (
	"encoding/json"
	"net/http"
	"net/url"
)

// Round 14g: a zone's rulesets, the entry point of the phase
// http_request_firewall_custom and its rules, as far as the design note cites
// the real Rulesets API: read the entry point (404 when the zone has none),
// create the entry point ruleset, add, update and delete one rule, an
// expression over 4,096 characters and a zone over its plan's number of custom
// rules refused with a 400. The error codes of the two refusals are the fake's
// own guess (not confirmed against Cloudflare).

// PermWAF is the permission Zone WAF, Edit: Deny(PermWAF, true) makes every
// call of the rulesets answer 403.
const PermWAF = "waf"

// PhaseCustom is the phase of a zone's custom rules.
const PhaseCustom = "http_request_firewall_custom"

// Limits of the real API the fake keeps: the expression length and the Free
// plan's custom rules.
const (
	MaxExpression   = 4096
	DefaultRuleCap  = 5
	codeNoEntry     = 10003
	codeExprTooLong = 20120
	codeRuleCap     = 20217
)

// Rule is one rule of a ruleset.
type Rule struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	Expression  string `json:"expression"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

type ruleset struct {
	ID    string
	Name  string // "default" when the fake made it for a person's rule
	Rules []Rule
}

// rulesetState holds the zones' rulesets ("the person's" rules too).
type rulesetState struct {
	byZone map[string]*ruleset // zone id -> the entry point of PhaseCustom
	cap    int                 // 0: DefaultRuleCap
}

func (s *rulesetState) ruleCap() int {
	if s.cap <= 0 {
		return DefaultRuleCap
	}
	return s.cap
}

func (s *rulesetState) entry(zone string, create bool, id func() string) *ruleset {
	if s.byZone == nil {
		s.byZone = map[string]*ruleset{}
	}
	rs := s.byZone[zone]
	if rs == nil && create {
		rs = &ruleset{ID: id()}
		s.byZone[zone] = rs
	}
	return rs
}

// SetRuleCap sets how many custom rules a zone holds (the plan's limit; the
// default is the Free plan's 5).
func (f *Fake) SetRuleCap(n int) {
	f.mu.Lock()
	f.rulesets.cap = n
	f.mu.Unlock()
}

// AddRule adds a rule at the end of the zone's custom rules, as a person
// would; it makes the entry point when the zone has none.
func (f *Fake) AddRule(zoneName string, r Rule) Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		if z.Name == zoneName {
			rs := f.rulesets.entry(z.ID, true, func() string { return f.id("rs") })
			if r.ID == "" {
				r.ID = f.id("rule")
			}
			rs.Rules = append(rs.Rules, r)
			return r
		}
	}
	return Rule{}
}

// Rules is a copy of the zone's custom rules; ok is false when the zone has no
// entry point.
func (f *Fake) Rules(zoneName string) (rules []Rule, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		if z.Name == zoneName {
			rs := f.rulesets.byZone[z.ID]
			if rs == nil {
				return nil, false
			}
			return append([]Rule(nil), rs.Rules...), true
		}
	}
	return nil, false
}

// EditRule changes the rule with the ID in place (a person's edit by hand).
func (f *Fake) EditRule(zoneName, id string, change func(*Rule)) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		if z.Name != zoneName || f.rulesets.byZone[z.ID] == nil {
			continue
		}
		rs := f.rulesets.byZone[z.ID]
		for i := range rs.Rules {
			if rs.Rules[i].ID == id {
				change(&rs.Rules[i])
				return true
			}
		}
	}
	return false
}

// DeleteRule removes the rule with the ID (a person's delete by hand).
func (f *Fake) DeleteRule(zoneName, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.zones {
		rs := f.rulesets.byZone[z.ID]
		if z.Name != zoneName || rs == nil {
			continue
		}
		for i := range rs.Rules {
			if rs.Rules[i].ID == id {
				rs.Rules = append(rs.Rules[:i], rs.Rules[i+1:]...)
				return true
			}
		}
	}
	return false
}

func rulesetJSON(zone string, rs *ruleset) map[string]any {
	rules := rs.Rules
	if rules == nil {
		rules = []Rule{}
	}
	name := rs.Name
	if name == "" {
		name = "default"
	}
	return map[string]any{"id": rs.ID, "name": name, "kind": "zone", "phase": PhaseCustom, "rules": rules, "zone": zone}
}

// zoneRulesets answers /zones/{id}/rulesets/... . It runs under f.mu.
func (f *Fake) zoneRulesets(w http.ResponseWriter, r *http.Request, parts []string, q url.Values, body string) {
	_ = q
	if f.zoneByID(parts[1]) == nil {
		reply(w, 404, nil, nil, apiErr{7003, "zone not found"})
		return
	}
	if f.denied[PermWAF] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	zone, mk := parts[1], func() string { return f.id("rs") }
	switch {
	// GET /zones/{z}/rulesets/phases/{phase}/entrypoint
	case len(parts) == 6 && parts[3] == "phases" && parts[5] == "entrypoint" && r.Method == http.MethodGet:
		rs := f.rulesets.entry(zone, false, mk)
		if parts[4] != PhaseCustom || rs == nil {
			reply(w, 404, nil, nil, apiErr{codeNoEntry, "could not find entrypoint ruleset"})
			return
		}
		reply(w, 200, rulesetJSON(zone, rs), nil)
	// POST /zones/{z}/rulesets: the entry point, with its first rules.
	case len(parts) == 3 && r.Method == http.MethodPost:
		var in struct {
			Name  string `json:"name"`
			Phase string `json:"phase"`
			Rules []Rule `json:"rules"`
		}
		if err := json.Unmarshal([]byte(body), &in); err != nil || in.Phase != PhaseCustom {
			reply(w, 400, nil, nil, apiErr{20012, "invalid ruleset"})
			return
		}
		if f.rulesets.entry(zone, false, mk) != nil {
			reply(w, 409, nil, nil, apiErr{20217, "a ruleset for this phase exists already"})
			return
		}
		if len(in.Rules) > f.rulesets.ruleCap() {
			reply(w, 400, nil, nil, apiErr{codeRuleCap, "exceeded the maximum number of rules"})
			return
		}
		for _, ru := range in.Rules {
			if len(ru.Expression) > MaxExpression {
				reply(w, 400, nil, nil, apiErr{codeExprTooLong, "the expression is too long"})
				return
			}
		}
		rs := f.rulesets.entry(zone, true, mk)
		rs.Name = in.Name
		for _, ru := range in.Rules {
			ru.ID = f.id("rule")
			rs.Rules = append(rs.Rules, ru)
		}
		reply(w, 200, rulesetJSON(zone, rs), nil)
	// DELETE /zones/{z}/rulesets/{id}: the real API answers 204 with no body.
	case len(parts) == 4 && r.Method == http.MethodDelete:
		rs := f.rulesets.entry(zone, false, mk)
		if rs == nil || rs.ID != parts[3] {
			reply(w, 404, nil, nil, apiErr{codeNoEntry, "could not find ruleset"})
			return
		}
		delete(f.rulesets.byZone, zone)
		w.WriteHeader(http.StatusNoContent)
	// POST /zones/{z}/rulesets/{id}/rules
	case len(parts) == 5 && parts[4] == "rules" && r.Method == http.MethodPost:
		rs := f.rulesets.entry(zone, false, mk)
		if rs == nil || rs.ID != parts[3] {
			reply(w, 404, nil, nil, apiErr{codeNoEntry, "could not find ruleset"})
			return
		}
		var ru Rule
		if err := json.Unmarshal([]byte(body), &ru); err != nil || ru.Action == "" {
			reply(w, 400, nil, nil, apiErr{20012, "invalid rule"})
			return
		}
		if len(rs.Rules) >= f.rulesets.ruleCap() {
			reply(w, 400, nil, nil, apiErr{codeRuleCap, "exceeded the maximum number of rules"})
			return
		}
		if len(ru.Expression) > MaxExpression {
			reply(w, 400, nil, nil, apiErr{codeExprTooLong, "the expression is too long"})
			return
		}
		ru.ID = f.id("rule")
		rs.Rules = append(rs.Rules, ru)
		reply(w, 200, rulesetJSON(zone, rs), nil)
	// PATCH and DELETE /zones/{z}/rulesets/{id}/rules/{rule}
	case len(parts) == 6 && parts[4] == "rules" && (r.Method == http.MethodPatch || r.Method == http.MethodDelete):
		rs := f.rulesets.entry(zone, false, mk)
		if rs == nil || rs.ID != parts[3] {
			reply(w, 404, nil, nil, apiErr{codeNoEntry, "could not find ruleset"})
			return
		}
		for i := range rs.Rules {
			if rs.Rules[i].ID != parts[5] {
				continue
			}
			if r.Method == http.MethodDelete {
				rs.Rules = append(rs.Rules[:i], rs.Rules[i+1:]...)
				reply(w, 200, rulesetJSON(zone, rs), nil)
				return
			}
			next := rs.Rules[i]
			if err := json.Unmarshal([]byte(body), &next); err != nil {
				reply(w, 400, nil, nil, apiErr{20012, "invalid rule"})
				return
			}
			if len(next.Expression) > MaxExpression {
				reply(w, 400, nil, nil, apiErr{codeExprTooLong, "the expression is too long"})
				return
			}
			next.ID = rs.Rules[i].ID
			rs.Rules[i] = next
			reply(w, 200, rulesetJSON(zone, rs), nil)
			return
		}
		reply(w, 404, nil, nil, apiErr{codeNoEntry, "could not find rule"})
	default:
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
	}
}
