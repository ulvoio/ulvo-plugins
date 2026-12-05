package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 14e: a login in front of a service, made with Cloudflare Access
// (design note stage-14e-access-login.md and its security review). The seams
// that call this file are in converge.go, actions.go and plugin.go; the names
// are in edgenames.go.
//
// Per wanted login (one per service and environment, its Name): the reusable
// policy and the application named loginObjectName(Name), the application on
// the login's hosts with that policy only and the account's one-time PIN
// provider as its only identity provider. The answer is "on" only after both
// were read back as wanted, and its LoginHash is the hash of the list READ
// BACK (review 2). Every object of ours carries loginPrefix(), with the server
// and the connection in it (review 1); nothing else is ever changed or
// deleted (E8). No identity provider is ever made (review 5).

const sessionLogin = "24h"

// loginNamePattern is a Name the core sends: project.environment.service.
var loginNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9-]*$`)

// The plugin's memory of the logins (memory only, per plugin value): whether
// a converge since the start found nothing of ours left to sweep, and the
// last answers, for status.
type loginMemo struct {
	clean  bool
	hosts  int
	closed int
	why    string
	// allowed is, per application name, every entry a policy written by this
	// process since the application's last revoke let in: who may hold a
	// session. An application not in it is unknown (this process has not
	// revoked it yet). Before the answer is "on" (review 3, fix list row 10)
	// the sessions are revoked when the application is unknown, so the first
	// converge after a start revokes once per application (a list changed
	// while the plugin was down keeps no removed address's session), or when
	// an entry of allowed is not in the new list. A failed revoke leaves the
	// entry in allowed, so the next converge tries again.
	allowed map[string][]string
}

// needsRevoke says whether the sessions of the application name must end
// before entries is answered "on", and notes that entries may now log in.
func (m *loginMemo) needsRevoke(name string, entries []string) bool {
	prev, known := m.allowed[name]
	if !known {
		return true
	}
	need := false
	for _, e := range prev {
		need = need || !slices.Contains(entries, e)
	}
	m.allowed[name] = unionSorted(prev, entries)
	return need
}

// revoked notes that the sessions of name ended with entries the only list
// that may log in from now on.
func (m *loginMemo) revoked(name string, entries []string) {
	if m.allowed == nil {
		m.allowed = map[string][]string{}
	}
	m.allowed[name] = slices.Clone(entries)
}

func unionSorted(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	sort.Strings(out)
	return slices.Compact(out)
}

var loginMemos = struct {
	mu sync.Mutex
	m  map[*plugin]*loginMemo
}{m: map[*plugin]*loginMemo{}}

func (p *plugin) loginMemo() *loginMemo {
	loginMemos.mu.Lock()
	defer loginMemos.mu.Unlock()
	m := loginMemos.m[p]
	if m == nil {
		m = &loginMemo{}
		loginMemos.m[p] = m
	}
	return m
}

// validLoginEntry is the core's rule again (E9): "local@domain" or "@domain",
// ASCII lower case, at most 254 bytes.
func validLoginEntry(e string) bool {
	if e == "" || len(e) > 254 || e != strings.ToLower(e) {
		return false
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || strings.Contains(domain, "@") || !validHost(domain) || !strings.Contains(domain, ".") {
		return false
	}
	for _, c := range local {
		if c <= ' ' || c > '~' || strings.ContainsRune(`"(),:;<>[\]`, c) {
			return false
		}
	}
	return true
}

// loginInclude is the policy's include list of the entries: an address as
// {"email":{"email":..}}, a "@domain" as {"email_domain":{"domain":..}}.
func loginInclude(entries []string) []map[string]any {
	out := make([]map[string]any, len(entries))
	for i, e := range entries {
		if strings.HasPrefix(e, "@") {
			out[i] = map[string]any{"email_domain": map[string]any{"domain": e[1:]}}
		} else {
			out[i] = map[string]any{"email": map[string]any{"email": e}}
		}
	}
	return out
}

// entriesOf reads the entries back from a policy's include list; ok is false
// when the list has anything that is not an address or a domain.
func entriesOf(include []map[string]any) (entries []string, ok bool) {
	for _, it := range include {
		if len(it) != 1 {
			return nil, false
		}
		switch {
		case it["email"] != nil:
			m, _ := it["email"].(map[string]any)
			s, _ := m["email"].(string)
			if s == "" {
				return nil, false
			}
			entries = append(entries, lower(s))
		case it["email_domain"] != nil:
			m, _ := it["email_domain"].(map[string]any)
			s, _ := m["domain"].(string)
			if s == "" {
				return nil, false
			}
			entries = append(entries, "@"+lower(s))
		default:
			return nil, false
		}
	}
	sort.Strings(entries)
	return entries, true
}

// loginApp is an application as the login reads it back.
type loginApp struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Domain       string   `json:"domain"`
	AllowedIdPs  []string `json:"allowed_idps"`
	Destinations []struct {
		Type string `json:"type"`
		URI  string `json:"uri"`
	} `json:"destinations"`
	Policies []struct {
		ID         string `json:"id"`
		Precedence int    `json:"precedence"`
	} `json:"policies"`
}

func (c *apiClient) loginApps(ctx context.Context, account string) ([]loginApp, error) {
	return accessList[loginApp](ctx, c, "list access applications", accessPath(account, "apps"))
}

// revokeAppTokens ends every session of an application:
// POST /accounts/{id}/access/apps/{app_id}/revoke_tokens.
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/applications/methods/revoke_tokens/
// UNCONFIRMED: the answer's body (the plugin reads only the status).
func (c *apiClient) revokeAppTokens(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "revoke access sessions", http.MethodPost, accessPath(account, "apps/"+id+"/revoke_tokens"), nil, nil)
	return err
}

// loginGroup is one wanted login and the hosts of the request that ask it.
type loginGroup struct {
	name    string
	entries []string // sorted
	hosts   []string // sorted
	answer  string   // set when the group is decided before Access
	why     string
}

func (g *loginGroup) refuse(why string) {
	if g.answer == "" {
		g.answer, g.why = sdk.LoginRefused, why
	}
}

func (s loginGroup) body(name, idp, policyID string) map[string]any {
	dest := make([]map[string]any, len(s.hosts))
	for i, h := range s.hosts {
		dest[i] = map[string]any{"type": "public", "uri": h}
	}
	return map[string]any{
		"type": "self_hosted", "name": name, "domain": s.hosts[0], "session_duration": sessionLogin,
		"destinations": dest, "policies": []map[string]any{{"id": policyID, "precedence": 1}},
		"allowed_idps": []string{idp}, "auto_redirect_to_identity": true,
	}
}

// sameApp says whether the application read back is the one wanted: its
// hosts, the one policy, the one identity provider.
func (s loginGroup) sameApp(a loginApp, idp, policyID string) bool {
	if a.Type != "self_hosted" || len(a.Policies) != 1 || a.Policies[0].ID != policyID ||
		len(a.AllowedIdPs) != 1 || a.AllowedIdPs[0] != idp || !strings.EqualFold(a.Domain, s.hosts[0]) {
		return false
	}
	var got []string
	for _, d := range a.Destinations {
		if d.Type != "public" {
			return false
		}
		got = append(got, lower(d.URI))
	}
	sort.Strings(got)
	return slices.Equal(got, s.hosts)
}

// loginRun is one converge's logins between prepareLogins and finishLogins.
type loginRun struct {
	memo   *loginMemo
	groups map[string]*loginGroup
	byHost map[string]*loginGroup
	// pols and apps are the lists read before the writes; listed: both were
	// read, so the sweep may run after the hosts are settled.
	pols   []accessPolicy
	apps   []loginApp
	listed bool
}

// prepareLogins writes the Access objects of every login of r BEFORE the
// tunnel's routes and the CNAMEs are written (fix list row 15): a host is
// never reachable at the tunnel ahead of its application. It runs under p.mu.
func (p *plugin) prepareLogins(ctx context.Context, r sdk.EdgeRequest) *loginRun {
	run := p.loginGroups(r)
	if !p.tunnelOn {
		for _, g := range run.groups {
			g.refuse("a login needs the host to go through the tunnel")
		}
	}
	if len(run.groups) > 0 || !run.memo.clean {
		p.settleLogins(ctx, run)
	}
	return run
}

// finishLogins runs after the hosts are settled: E1 on the answers, then the
// sweep of what no host asks any more (E5: the routes of a host that left are
// gone by now, so Access goes last), then each answer's Login and LoginHash
// (the hash of the list read back).
func (p *plugin) finishLogins(ctx context.Context, run *loginRun, res *sdk.EdgeResponse) {
	memo, byHost := run.memo, run.byHost
	answerOf := map[string]*sdk.EdgeAnswer{}
	for i := range res.Hosts {
		answerOf[res.Hosts[i].Host] = &res.Hosts[i]
	}
	// E1: only a host the tunnel carries gets a login; the objects written
	// for it stay until the host stops asking (they guard more, never less).
	for host, g := range byHost {
		if a := answerOf[host]; a == nil || a.Kind != sdk.EdgeKindEdge {
			if g.answer == "" || g.answer == sdk.LoginOn {
				g.answer, g.why = sdk.LoginRefused, "a login needs the host to go through the tunnel"
			}
		}
	}
	if run.listed && p.sweepLogins(ctx, run.groups, run.pols, run.apps) {
		memo.clean = len(run.groups) == 0
	}
	memo.hosts, memo.closed = len(byHost), 0
	for host, g := range byHost {
		a := answerOf[host]
		if a == nil {
			continue
		}
		a.Login, a.LoginHash = g.answer, ""
		if g.answer == sdk.LoginOn {
			a.LoginHash = sdk.LoginHashOf(g.name, g.entries)
			continue
		}
		memo.closed++
		memo.why = g.why
		if a.Error == "" && g.why != "" {
			a.Error = clean("login: "+g.why, p.token)
		}
	}
}

// loginGroups gathers and checks the logins of r (E9).
func (p *plugin) loginGroups(r sdk.EdgeRequest) *loginRun {
	memo := p.loginMemo()
	groups := map[string]*loginGroup{}
	byHost := map[string]*loginGroup{}
	for _, h := range r.Hosts {
		if h.Login == nil {
			continue
		}
		host := lower(strings.TrimSpace(h.Host))
		name := h.Login.Name
		g := groups[name]
		if g == nil {
			e := slices.Clone(h.Login.Entries)
			sort.Strings(e)
			g = &loginGroup{name: name, entries: e}
			groups[name] = g
			if len(name) > sdk.MaxLoginName || !loginNamePattern.MatchString(name) {
				g.refuse("the login's name is not valid")
			}
			if len(e) == 0 || len(e) > sdk.MaxLoginEntries {
				g.refuse(fmt.Sprintf("a login lists 1 to %d entries", sdk.MaxLoginEntries))
			}
			for i, x := range e {
				if !validLoginEntry(x) || (i > 0 && e[i-1] == x) {
					g.refuse("an entry of the login is not an address or @domain, or is listed twice")
					break
				}
			}
		} else if !slices.Equal(sortedCopy(h.Login.Entries), g.entries) {
			g.refuse("the hosts of one login ask different lists")
		}
		g.hosts = append(g.hosts, host)
		byHost[host] = g
	}
	return &loginRun{memo: memo, groups: groups, byHost: byHost}
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	sort.Strings(c)
	return c
}

// settleLogins does the Access part: it decides every group that is not yet
// refused and keeps the lists for the sweep (finishLogins). A Cloudflare that
// does not answer leaves the groups pending and deletes nothing.
func (p *plugin) settleLogins(ctx context.Context, run *loginRun) {
	groups, memo := run.groups, run.memo
	all := func(answer, why string) {
		for _, g := range groups {
			if g.answer == "" {
				g.answer, g.why = answer, why
			}
		}
	}
	if p.api == nil || p.accountID == "" {
		all(sdk.LoginRefused, "this connection has no account yet: run connect")
		return
	}
	// Review 6: the zone of every host lies in the connection's account.
	if len(groups) > 0 {
		zones, err := p.tokenZones(ctx, false)
		if err != nil {
			all(sdk.LoginPending, "Cloudflare did not answer: "+clean(err.Error(), p.token))
			return
		}
		for _, g := range groups {
			for _, h := range g.hosts {
				if z, _ := zoneOf(h, zones); z == nil || z.Account.ID != p.accountID {
					g.refuse("the zone of " + h + " is in another Cloudflare account than the connection's")
				}
			}
		}
	}
	// Review 5: the account's one-time PIN provider is used, never made.
	idp := ""
	if len(groups) > 0 {
		idps, err := p.api.identityProviders(ctx, p.accountID)
		switch {
		case err != nil && (isStatus(err, 404) || isCode(err, 12130)):
			all(sdk.LoginRefused, "this account has no Zero Trust organization: set up Zero Trust once at "+dashboardURL)
		case err != nil && forbidden(err):
			all(sdk.LoginRefused, "the token lacks the permission "+permAccessOrg)
		case err != nil && refusedByCloudflare(err):
			all(sdk.LoginRefused, refusalText(err))
		case err != nil:
			all(sdk.LoginPending, "Cloudflare did not answer: "+clean(err.Error(), p.token))
			return
		}
		for _, i := range idps {
			if i.Type == "onetimepin" && i.ID != "" {
				idp = i.ID
				break
			}
		}
		if err == nil && idp == "" {
			all(sdk.LoginRefused, "the account has no one-time PIN login method: an administrator adds it in Zero Trust, Settings, Authentication")
		}
	}
	pols, err := p.api.accessPolicies(ctx, p.accountID)
	if err == nil {
		var apps []loginApp
		if apps, err = p.api.loginApps(ctx, p.accountID); err == nil {
			for _, g := range sortedGroups(groups) {
				if g.answer == "" {
					p.settleGroup(ctx, g, idp, pols, apps, memo)
				}
			}
			run.pols, run.apps, run.listed = pols, apps, true
			return
		}
	}
	switch {
	case forbidden(err):
		all(sdk.LoginRefused, "the token lacks the permission "+permAccessApps)
		if len(groups) == 0 {
			memo.clean = true // a token without Access has made nothing there
		}
	case refusedByCloudflare(err):
		all(sdk.LoginRefused, refusalText(err))
	default:
		all(sdk.LoginPending, "Cloudflare did not answer: "+clean(err.Error(), p.token))
	}
}

func sortedGroups(groups map[string]*loginGroup) []*loginGroup {
	out := make([]*loginGroup, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.hosts)
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// discard is a LineWriter for the converge, which has no lines to write.
type discard struct{}

func (discard) Line(string) error { return nil }

// settleGroup writes the policy and the application of one login, reads both
// back, revokes the sessions when an entry left the list (review 3) and only
// then answers on.
func (p *plugin) settleGroup(ctx context.Context, g *loginGroup, idp string, pols []accessPolicy, apps []loginApp, memo *loginMemo) {
	name := p.loginObjectName(g.name)
	fail := func(err error) {
		switch {
		case forbidden(err):
			g.answer, g.why = sdk.LoginRefused, "the token lacks the permission "+permAccessApps
		case refusedByCloudflare(err):
			g.answer, g.why = sdk.LoginRefused, refusalText(err)
		default:
			g.answer, g.why = sdk.LoginPending, "Cloudflare did not answer: "+clean(err.Error(), p.token)
		}
	}
	// Decided before the write: the list about to be written joins allowed.
	revoke := memo.needsRevoke(name, g.entries)
	spec := policySpec{name: name, decision: "allow", session: sessionLogin, include: loginInclude(g.entries)}
	polID, err := p.ensurePolicy(ctx, discard{}, pols, spec)
	if err != nil {
		if strings.Contains(err.Error(), "more than one") {
			g.answer, g.why = sdk.LoginRefused, clean(err.Error(), p.token)
			return
		}
		fail(err)
		return
	}
	var found []loginApp
	for _, a := range apps {
		if a.Name == name {
			found = append(found, a)
		}
	}
	appID := ""
	switch {
	case len(found) > 1:
		g.answer, g.why = sdk.LoginRefused, "more than one Access application is named "+name+": remove the extra ones in the dashboard"
		return
	case len(found) == 1 && g.sameApp(found[0], idp, polID):
		appID = found[0].ID
	case len(found) == 1:
		if err := p.api.updateAccessApp(ctx, p.accountID, found[0].ID, g.body(name, idp, polID)); err != nil {
			fail(err)
			return
		}
		appID = found[0].ID
	default:
		n, err := p.api.createAccessApp(ctx, p.accountID, g.body(name, idp, polID))
		if err != nil {
			fail(err)
			return
		}
		if n.ID == "" {
			g.answer, g.why = sdk.LoginPending, "cloudflare create access application: the answer has no id"
			return
		}
		appID = n.ID
	}
	// The read back (review 2): the answer is the list Cloudflare holds.
	pols2, err := p.api.accessPolicies(ctx, p.accountID)
	if err != nil {
		fail(err)
		return
	}
	apps2, err := p.api.loginApps(ctx, p.accountID)
	if err != nil {
		fail(err)
		return
	}
	var got []string
	okPol := false
	for _, h := range pols2 {
		if h.ID == polID && h.Name == name && h.Decision == "allow" {
			got, okPol = entriesOf(h.Include)
		}
	}
	okApp := false
	for _, a := range apps2 {
		if a.ID == appID && a.Name == name {
			okApp = g.sameApp(a, idp, polID)
		}
	}
	if !okPol || !okApp {
		g.answer, g.why = sdk.LoginPending, "Cloudflare does not show the login as it was written yet"
		return
	}
	// The hash the core compares is of what was read back: a list that
	// differs from the one asked never matches the core's own.
	if revoke {
		if err := p.api.revokeAppTokens(ctx, p.accountID, appID); err != nil {
			fail(err)
			return
		}
		memo.revoked(name, unionSorted(g.entries, got))
	} else {
		memo.allowed[name] = unionSorted(memo.allowed[name], got)
	}
	g.entries, g.answer, g.why = got, sdk.LoginOn, ""
}

// sweepLogins deletes the applications and then the policies of OUR prefix
// that no group asks (E5); it reports whether nothing failed.
func (p *plugin) sweepLogins(ctx context.Context, groups map[string]*loginGroup, pols []accessPolicy, apps []loginApp) bool {
	prefix := p.loginPrefix()
	wanted := map[string]bool{}
	for n := range groups {
		wanted[p.loginObjectName(n)] = true
	}
	ok := true
	for _, a := range apps {
		if strings.HasPrefix(a.Name, prefix) && !wanted[a.Name] {
			if err := p.api.deleteAccessApp(ctx, p.accountID, a.ID); err != nil && !isStatus(err, 404) {
				ok = false
				continue
			}
			delete(p.loginMemo().allowed, a.Name)
		}
	}
	if !ok {
		return false // a policy an application still names cannot go
	}
	for _, h := range pols {
		if strings.HasPrefix(h.Name, prefix) && !wanted[h.Name] {
			if err := p.api.deleteAccessPolicy(ctx, p.accountID, h.ID); err != nil && !isStatus(err, 404) {
				ok = false
			}
		}
	}
	return ok
}

// removeLogins deletes every Access policy and application named with
// loginPrefix (disconnect); it returns what stays at Cloudflare.
func (p *plugin) removeLogins(ctx context.Context, out sdk.LineWriter) (stays []string) {
	if p.api == nil || p.accountID == "" {
		return nil
	}
	prefix := p.loginPrefix()
	stay := func(what string, err error) {
		stays = append(stays, what)
		_ = p.say(out, "stays: %s (%s)", what, clean(err.Error(), p.token))
	}
	apps, err := p.api.loginApps(ctx, p.accountID)
	if err != nil && forbidden(err) {
		_ = p.say(out, "logins: the token lacks %s, so Access was not looked at; if a service had a login, its application and policy stay", permAccessApps)
		return nil
	}
	if err != nil {
		stay("the logins' Access applications", err)
		return stays
	}
	n := 0
	appStays := false
	for _, a := range apps {
		if !strings.HasPrefix(a.Name, prefix) {
			continue
		}
		if err := p.api.deleteAccessApp(ctx, p.accountID, a.ID); err != nil && !isStatus(err, 404) {
			stay("application "+a.Name, err)
			appStays = true
			continue
		}
		n++
		delete(p.loginMemo().allowed, a.Name)
		_ = p.say(out, "application %s: removed", a.Name)
	}
	if appStays {
		stays = append(stays, "the logins' Access policies (an application still names them)")
		return stays
	}
	pols, err := p.api.accessPolicies(ctx, p.accountID)
	if err != nil {
		stay("the logins' Access policies", err)
		return stays
	}
	for _, h := range pols {
		if !strings.HasPrefix(h.Name, prefix) {
			continue
		}
		if err := p.api.deleteAccessPolicy(ctx, p.accountID, h.ID); err != nil && !isStatus(err, 404) {
			stay("policy "+h.Name, err)
			continue
		}
		n++
		_ = p.say(out, "policy %s: removed", h.Name)
	}
	if n == 0 && len(stays) == 0 {
		_ = p.say(out, "logins: nothing of ours in Access")
	}
	if len(stays) == 0 {
		p.loginMemo().clean = true
	}
	return stays
}

// statusLogins writes the logins' lines of the action status.
func (p *plugin) statusLogins(out sdk.LineWriter) {
	m := p.loginMemo()
	if m.hosts == 0 {
		return
	}
	line := fmt.Sprintf("logins: %d hosts, %d not on", m.hosts, m.closed)
	if m.closed > 0 && m.why != "" {
		line += " (" + m.why + ")"
	}
	_ = p.say(out, "%s", line)
}

// loginLeftover is the name of a login object of another server id.
var loginLeftover = regexp.MustCompile(`^ulvo-[0-9a-f]{32}-[a-z0-9.-]*-login_`)

// leftoverLogins lists Access objects named "ulvo-<another server id>-...-login_".
// It removes nothing: they may belong to a server that still runs.
func (p *plugin) leftoverLogins(ctx context.Context, say func(format string, a ...any)) {
	if p.api == nil || p.accountID == "" {
		return
	}
	own := "ulvo-" + p.serverID + "-"
	if apps, err := p.api.loginApps(ctx, p.accountID); err == nil {
		for _, a := range apps {
			if loginLeftover.MatchString(a.Name) && !strings.HasPrefix(a.Name, own) {
				say("leftover Access application of another server id: %s; not removed", clip(a.Name, 120))
			}
		}
	} else if !forbidden(err) && !errors.Is(err, context.Canceled) {
		say("the Access applications could not be read for leftovers")
	}
	if pols, err := p.api.accessPolicies(ctx, p.accountID); err == nil {
		for _, h := range pols {
			if loginLeftover.MatchString(h.Name) && !strings.HasPrefix(h.Name, own) {
				say("leftover Access policy of another server id: %s; not removed", clip(h.Name, 120))
			}
		}
	}
}
