package main

// The console (round 14d): a Cloudflare Access application in front of the
// server's own domain. The action `console` writes the Access objects; the
// converge only proves they are still there (consoleProof) before it routes
// the host, and removes the route when they are not.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"sort"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

const (
	maxConsoleEmails = 20
	// rerun ends every refusal of the proof.
	rerun         = "run 'podos cloudflare console on' again"
	sessionPeople = "24h"
	hooksPath     = "/hooks/git"
)

// accessName is the exact name of one of our Access objects.
func (p *plugin) accessName(kind string) string { return "podos-" + p.serverID + "-" + kind }

func parseEmails(s string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, e := range strings.Split(s, ",") {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if a, err := mail.ParseAddress(e); err != nil || a.Address != e || a.Name != "" || len(e) > 254 {
			return nil, fmt.Errorf("%q is not an e-mail address", clip(e, 60))
		}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one e-mail address is needed")
	}
	if len(out) > maxConsoleEmails {
		return nil, fmt.Errorf("at most %d e-mail addresses", maxConsoleEmails)
	}
	sort.Strings(out)
	return out, nil
}

// noOrganization is Cloudflare's answer for an account without Zero Trust.
func noOrganization(err error, o accessOrg) bool {
	if err == nil {
		return o.AuthDomain == ""
	}
	return isStatus(err, 404) || isCode(err, 12130)
}

// console is the action: state on|off, host, emails, cli, new_token.
func (p *plugin) console(ctx context.Context, args sdk.Args, out sdk.LineWriter) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.needAPI(); err != nil {
		return err
	}
	if p.accountID == "" {
		return p.fail(errors.New("this connection has no account yet: run connect"))
	}
	switch strings.ToLower(strings.TrimSpace(args["state"])) {
	case "on":
		return p.consoleOn(ctx, args, out)
	case "off":
		host := lower(strings.TrimSpace(args["host"]))
		if host != "" && !validHost(host) {
			return sdk.Errorf(sdk.CodeInvalid, "the host is not a valid host name")
		}
		return p.consoleStays("console off", p.removeConsole(ctx, out, host, true))
	}
	return sdk.Errorf(sdk.CodeInvalid, "state must be on or off")
}

func (p *plugin) consoleStays(what string, stays []string) error {
	if len(stays) == 0 {
		return nil
	}
	return p.fail(fmt.Errorf("%s is incomplete; at Cloudflare stays: %s", what, strings.Join(stays, "; ")))
}

// policySpec is a reusable policy as we want it.
type policySpec struct {
	name, decision, session string
	include                 []map[string]any
}

func (s policySpec) body() map[string]any {
	b := map[string]any{"name": s.name, "decision": s.decision, "include": s.include}
	if s.session != "" {
		b["session_duration"] = s.session
	}
	return b
}

func canon(items []map[string]any) string {
	l := make([]string, len(items))
	for i, it := range items {
		b, _ := json.Marshal(it)
		l[i] = string(b)
	}
	sort.Strings(l)
	return strings.Join(l, "\n")
}

func (s policySpec) same(h accessPolicy) bool {
	return h.Decision == s.decision && (s.session == "" || h.SessionDuration == s.session) && canon(h.Include) == canon(s.include)
}

func emailInclude(emails []string) []map[string]any {
	out := make([]map[string]any, len(emails))
	for i, e := range emails {
		out[i] = map[string]any{"email": map[string]any{"email": e}}
	}
	return out
}

// ensurePolicy finds the policy by its exact name, makes it when absent and
// updates it when different; it says which.
func (p *plugin) ensurePolicy(ctx context.Context, out sdk.LineWriter, have []accessPolicy, s policySpec) (string, error) {
	var found []accessPolicy
	for _, h := range have {
		if h.Name == s.name {
			found = append(found, h)
		}
	}
	switch {
	case len(found) > 1:
		return "", fmt.Errorf("more than one Access policy is named %s: remove the extra ones in the dashboard", s.name)
	case len(found) == 1 && s.same(found[0]):
		_ = p.say(out, "policy %s: left", s.name)
		return found[0].ID, nil
	case len(found) == 1:
		if err := p.api.updateAccessPolicy(ctx, p.accountID, found[0].ID, s.body()); err != nil {
			return "", p.permit(err, permAccessApps)
		}
		_ = p.say(out, "policy %s: updated", s.name)
		return found[0].ID, nil
	}
	n, err := p.api.createAccessPolicy(ctx, p.accountID, s.body())
	if err != nil {
		return "", p.permit(err, permAccessApps)
	}
	if n.ID == "" {
		return "", fmt.Errorf("cloudflare create access policy: the answer has no id")
	}
	_ = p.say(out, "policy %s: made", s.name)
	return n.ID, nil
}

// appSpec is an application as we want it.
type appSpec struct {
	name, domain string
	policies     []string // ids, in precedence order
	idp          string   // "" for none
	console      bool     // the console application: redirect to the identity provider, 401 for a failed service token
}

func (s appSpec) body() map[string]any {
	pol := make([]map[string]any, len(s.policies))
	for i, id := range s.policies {
		pol[i] = map[string]any{"id": id, "precedence": i + 1}
	}
	b := map[string]any{
		"type": "self_hosted", "name": s.name, "domain": s.domain, "session_duration": sessionPeople,
		"destinations": []map[string]any{{"type": "public", "uri": s.domain}},
		"policies":     pol,
	}
	if s.console {
		b["allowed_idps"] = []string{s.idp}
		b["auto_redirect_to_identity"] = true
		b["service_auth_401_redirect"] = true
	}
	return b
}

func (s appSpec) same(h accessApp) bool {
	if h.Type != "self_hosted" || !strings.EqualFold(h.Domain, s.domain) || len(h.Policies) != len(s.policies) {
		return false
	}
	ps := append(h.Policies[:0:0], h.Policies...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Precedence < ps[j].Precedence })
	for i, id := range s.policies {
		if ps[i].ID != id {
			return false
		}
	}
	if s.console {
		return h.AutoRedirect && h.Service401 && len(h.AllowedIdPs) == 1 && h.AllowedIdPs[0] == s.idp
	}
	return true
}

func (p *plugin) ensureApp(ctx context.Context, out sdk.LineWriter, have []accessApp, s appSpec) (accessApp, error) {
	var found []accessApp
	for _, h := range have {
		if h.Name == s.name {
			found = append(found, h)
		}
	}
	switch {
	case len(found) > 1:
		return accessApp{}, fmt.Errorf("more than one Access application is named %s: remove the extra ones in the dashboard", s.name)
	case len(found) == 1 && s.same(found[0]):
		_ = p.say(out, "application %s: left", s.name)
		return found[0], nil
	case len(found) == 1:
		if err := p.api.updateAccessApp(ctx, p.accountID, found[0].ID, s.body()); err != nil {
			return accessApp{}, p.permit(err, permAccessApps)
		}
		_ = p.say(out, "application %s: updated (%s)", s.name, s.domain)
		return found[0], nil
	}
	n, err := p.api.createAccessApp(ctx, p.accountID, s.body())
	if err != nil {
		return accessApp{}, p.permit(err, permAccessApps)
	}
	if n.ID == "" || n.AUD == "" {
		return accessApp{}, fmt.Errorf("cloudflare create access application: the answer has no id or aud")
	}
	_ = p.say(out, "application %s: made (%s)", s.name, s.domain)
	return n, nil
}

// consoleOn is A2's steps 1 to 6. Every step is idempotent and finds its
// object again by the exact name. It never writes the tunnel's route or the
// DNS record: the converge does, after it has proved the application.
func (p *plugin) consoleOn(ctx context.Context, args sdk.Args, out sdk.LineWriter) error {
	host := lower(strings.TrimSpace(args["host"]))
	if !validHost(host) || strings.HasPrefix(host, "*.") {
		return sdk.Errorf(sdk.CodeInvalid, "the host is not a valid host name")
	}
	emails, err := parseEmails(args["emails"])
	if err != nil {
		return sdk.Errorf(sdk.CodeInvalid, "%s", err.Error())
	}
	if !p.tunnelOn {
		return sdk.Errorf(sdk.CodeInvalid, "the console needs the tunnel: this connection has it off")
	}
	cli, newToken := isOn(args["cli"]), isOn(args["new_token"])
	acct := p.accountID

	// 1. The organization (never made by API).
	org, err := p.api.accessOrganization(ctx, acct)
	if noOrganization(err, org) {
		return p.fail(fmt.Errorf("this account has no Zero Trust organization: set up Zero Trust once at %s (the Free plan asks for payment details), then run this again", dashboardURL))
	}
	if err != nil {
		return p.fail(p.permit(err, permAccessOrg))
	}
	team := lower(org.AuthDomain)
	if !teamPattern.MatchString(team) {
		return p.fail(errors.New("the organization's auth domain is not a <name>.cloudflareaccess.com host"))
	}
	_ = p.say(out, "organization: %s", team)

	// 2. The one-time PIN identity provider.
	idps, err := p.api.identityProviders(ctx, acct)
	if err != nil {
		return p.fail(p.permit(err, permAccessOrg))
	}
	idp := ""
	for _, i := range idps {
		if i.Type == "onetimepin" {
			idp = i.ID
			_ = p.say(out, "identity provider: one-time PIN, found (%s)", clip(i.Name, 60))
			break
		}
	}
	if idp == "" {
		n, err := p.api.createOneTimePIN(ctx, acct, "One-time PIN")
		if err != nil {
			return p.fail(p.permit(err, permAccessOrg))
		}
		if n.ID == "" {
			return p.fail(errors.New("cloudflare create identity provider: the answer has no id"))
		}
		idp = n.ID
		_ = p.say(out, "identity provider: one-time PIN, made")
	}

	// 3. The people policy.
	pols, err := p.api.accessPolicies(ctx, acct)
	if err != nil {
		return p.fail(p.permit(err, permAccessApps))
	}
	peopleID, err := p.ensurePolicy(ctx, out, pols, policySpec{name: p.accessName("people"), decision: "allow",
		session: sessionPeople, include: emailInclude(emails)})
	if err != nil {
		return p.fail(err)
	}

	// 4. The service token and its policy, or neither. The removal for
	// cli off waits until the application no longer names the policy.
	var tok serviceToken
	var cliID string
	reveal := map[string]string{}
	if cli {
		toks, err := p.api.serviceTokens(ctx, acct)
		if err != nil {
			return p.fail(p.permit(err, permAccessTokens))
		}
		var found []serviceToken
		for _, t := range toks {
			if t.Name == p.accessName("cli") {
				found = append(found, t)
			}
		}
		if len(found) > 1 {
			return p.fail(fmt.Errorf("more than one service token is named %s: remove the extra ones in the dashboard", p.accessName("cli")))
		}
		if len(found) == 1 && newToken {
			if err := p.api.deleteServiceToken(ctx, acct, found[0].ID); err != nil {
				return p.fail(p.permit(err, permAccessTokens))
			}
			_ = p.say(out, "service token %s: removed, to be made again", p.accessName("cli"))
			found = nil
		}
		if len(found) == 1 {
			tok = found[0]
			_ = p.say(out, "service token %s: left; its secret cannot be read again (use new_token to make a new one)", p.accessName("cli"))
		} else {
			tok, err = p.api.createServiceToken(ctx, acct, p.accessName("cli"))
			if err != nil {
				return p.fail(p.permit(err, permAccessTokens))
			}
			if tok.ID == "" || tok.ClientID == "" || tok.ClientSecret == "" {
				return p.fail(errors.New("cloudflare create service token: the answer has no id, client id or secret"))
			}
			reveal["access_id"], reveal["access_secret"] = tok.ClientID, tok.ClientSecret
			_ = p.say(out, "service token %s: made (the secret is shown once)", p.accessName("cli"))
		}
		cliID, err = p.ensurePolicy(ctx, out, pols, policySpec{name: p.accessName("cli"), decision: "non_identity",
			include: []map[string]any{{"service_token": map[string]any{"token_id": tok.ID}}}})
		if err != nil {
			return p.fail(err)
		}
	}

	// 5. The applications: the webhook's path first (it is the narrower), then
	// the console.
	hooksID, err := p.ensurePolicy(ctx, out, pols, policySpec{name: p.accessName("hooks"), decision: "bypass",
		include: []map[string]any{{"everyone": map[string]any{}}}})
	if err != nil {
		return p.fail(err)
	}
	apps, err := p.api.accessApps(ctx, acct)
	if err != nil {
		return p.fail(p.permit(err, permAccessApps))
	}
	if _, err := p.ensureApp(ctx, out, apps, appSpec{name: p.accessName("hooks"), domain: host + hooksPath, policies: []string{hooksID}}); err != nil {
		return p.fail(err)
	}
	consolePols := []string{peopleID}
	if cli {
		consolePols = append(consolePols, cliID)
	}
	app, err := p.ensureApp(ctx, out, apps, appSpec{name: p.accessName("console"), domain: host, policies: consolePols, idp: idp, console: true})
	if err != nil {
		return p.fail(err)
	}
	if !cli {
		if err := p.dropCLI(ctx, out, pols); err != nil {
			return p.fail(err)
		}
	}

	// 6. The answer.
	set := map[string]string{"access_team": team, "access_aud": app.AUD, "access_cli_id": tok.ClientID}
	if err := sdk.SetResult(out, set); err != nil {
		return err
	}
	if len(reveal) > 0 {
		if err := sdk.RevealResult(out, reveal); err != nil {
			return err
		}
	}
	p.lastErr = ""
	_ = p.say(out, "console: Access is in front of %s; the next converge routes it", host)
	return nil
}

// dropCLI removes the service token's policy and the token (cli off).
func (p *plugin) dropCLI(ctx context.Context, out sdk.LineWriter, pols []accessPolicy) error {
	for _, h := range pols {
		if h.Name == p.accessName("cli") {
			if err := p.api.deleteAccessPolicy(ctx, p.accountID, h.ID); err != nil && !isStatus(err, 404) {
				return p.permit(err, permAccessApps)
			}
			_ = p.say(out, "policy %s: removed", h.Name)
		}
	}
	toks, err := p.api.serviceTokens(ctx, p.accountID)
	if err != nil {
		return p.permit(err, permAccessTokens)
	}
	for _, t := range toks {
		if t.Name == p.accessName("cli") {
			if err := p.api.deleteServiceToken(ctx, p.accountID, t.ID); err != nil && !isStatus(err, 404) {
				return p.permit(err, permAccessTokens)
			}
			_ = p.say(out, "service token %s: removed", t.Name)
		}
	}
	return nil
}

// removeConsole is `off` and the first part of disconnect: the route and the
// record of the host first, then the two applications, the three policies and
// the service token. A failed step does not stop the rest, except that a
// route or record that could not be removed keeps all of Access in place
// (rule A2). It returns what stays. With strict false (disconnect) a token without the Access
// permissions is not a fault: a server that never had a console has nothing
// there, and a line says what that means.
func (p *plugin) removeConsole(ctx context.Context, out sdk.LineWriter, host string, strict bool) (stays []string) {
	acct := p.accountID
	stay := func(what string, err error) {
		stays = append(stays, what)
		_ = p.say(out, "stays: %s (%s)", what, clean(err.Error(), p.token))
	}
	apps, aerr := p.api.accessApps(ctx, acct)
	if aerr != nil && forbidden(aerr) && !strict {
		_ = p.say(out, "console: the token lacks %s, so Access was not looked at; if the console was on, its applications, policies and service token stay", permAccessApps)
		return nil
	}
	if aerr != nil {
		stay("the Access applications", aerr)
	}
	if host == "" {
		for _, a := range apps {
			if a.Name == p.accessName("console") {
				host = lower(a.Domain)
			}
		}
	}
	routeStays := false
	switch {
	case host == "":
		_ = p.say(out, "console: no host known, no route to remove")
	case !p.tunnelOn:
		_ = p.say(out, "console: the tunnel is off, no route to remove")
	default:
		if err := p.unrouteHost(ctx, host); err != nil {
			stay("the route and the record of "+host, err)
			routeStays = true
		} else {
			_ = p.say(out, "route and record of %s: removed (or none)", host)
		}
	}
	if routeStays {
		// Rule A2: Access goes only after the route and the record are gone.
		stays = append(stays, "the Access applications, policies and service token (the host is still routed)")
		_ = p.say(out, "stays: the Access applications, policies and service token, because the host is still routed; run 'podos cloudflare console off' again to finish")
		return stays
	}
	nothing := true
	del := func(what, name string, err error) {
		if err != nil && !isStatus(err, 404) {
			stay(what+" "+name, err)
			return
		}
		nothing = false
		_ = p.say(out, "%s %s: removed", what, name)
	}
	for _, a := range apps {
		if a.Name == p.accessName("hooks") || a.Name == p.accessName("console") {
			del("application", a.Name, p.api.deleteAccessApp(ctx, acct, a.ID))
		}
	}
	if pols, err := p.api.accessPolicies(ctx, acct); err != nil {
		if strict || !forbidden(err) {
			stay("the Access policies", err)
		}
	} else {
		for _, h := range pols {
			for _, k := range []string{"people", "cli", "hooks"} {
				if h.Name == p.accessName(k) {
					del("policy", h.Name, p.api.deleteAccessPolicy(ctx, acct, h.ID))
				}
			}
		}
	}
	if toks, err := p.api.serviceTokens(ctx, acct); err != nil {
		if strict || !forbidden(err) {
			stay("the service token "+p.accessName("cli"), err)
		}
	} else {
		for _, t := range toks {
			if t.Name == p.accessName("cli") {
				del("service token", t.Name, p.api.deleteServiceToken(ctx, acct, t.ID))
			}
		}
	}
	if nothing && len(stays) == 0 {
		_ = p.say(out, "console: nothing of ours in Access")
	}
	_ = p.say(out, "stays: the identity provider and the Zero Trust organization (they carry no name of ours)")
	return stays
}

// unrouteHost removes our CNAME of the host and then our route to it. What
// is not ours (another record, another route of that name) stays.
func (p *plugin) unrouteHost(ctx context.Context, host string) error {
	known, err := p.ownTunnel(ctx, false)
	if err != nil || !known {
		return p.permit(err, permTunnel)
	}
	zones, err := p.tokenZones(ctx, false)
	if err != nil {
		return p.permit(err, permZone)
	}
	if z, _ := zoneOf(host, zones); z != nil {
		recs, err := p.api.records(ctx, z.ID, url.Values{"type": {"CNAME"}, "content": {p.recordTarget()}, "name": {host}})
		if err != nil {
			return p.permit(err, permDNS)
		}
		for _, r := range recs {
			if p.ours(r) && strings.EqualFold(r.Name, host) {
				if err := p.api.deleteRecord(ctx, z.ID, r.ID); err != nil && !isStatus(err, 404) {
					return p.permit(err, permDNS)
				}
			}
		}
	}
	cfg, err := p.api.getConfig(ctx, p.accountID, p.tunnelID)
	if err != nil {
		return p.permit(err, permTunnel)
	}
	var keep []map[string]any
	removed := false
	for _, r := range ingressRules(cfg) {
		h, _ := r["hostname"].(string)
		if h == "" {
			continue
		}
		if svc, _ := r["service"].(string); strings.EqualFold(h, host) && svc == p.routeService() {
			removed = true
			continue
		}
		keep = append(keep, r)
	}
	if !removed {
		return nil
	}
	cfg["ingress"] = append(keep, map[string]any{"service": catchAllTarget})
	return p.permit(p.api.putConfig(ctx, p.accountID, p.tunnelID, cfg), permTunnel)
}

// consoleProof is the converge's read-only proof (A3). It returns the keys
// when everything holds; a refusal (the text ends with rerun) when something
// is missing or different; an error when Cloudflare did not answer, in which
// case the caller touches no route.
func (p *plugin) consoleProof(ctx context.Context, w sdk.ConsoleWant) (keys []sdk.AccessKey, refusal string, err error) {
	host, team := lower(strings.TrimSpace(w.Host)), strings.TrimSpace(w.Team)
	refuse := func(format string, a ...any) ([]sdk.AccessKey, string, error) {
		return nil, fmt.Sprintf(format, a...) + "; " + rerun, nil
	}
	switch {
	case !validHost(host) || strings.HasPrefix(host, "*."):
		return refuse("the console host is not a valid host name")
	case !teamPattern.MatchString(team):
		return refuse("the team is not a <name>.cloudflareaccess.com host")
	case w.Aud == "":
		return refuse("no application tag is known")
	}
	org, err := p.api.accessOrganization(ctx, p.accountID)
	if noOrganization(err, org) && (err == nil || !forbidden(err)) {
		return refuse("the account has no Zero Trust organization")
	}
	if err != nil {
		return nil, "", p.permit(err, permAccessOrg)
	}
	if lower(org.AuthDomain) != team {
		return refuse("the organization's auth domain is not the team")
	}
	pols, err := p.api.accessPolicies(ctx, p.accountID)
	if err != nil {
		return nil, "", p.permit(err, permAccessApps)
	}
	apps, err := p.api.accessApps(ctx, p.accountID)
	if err != nil {
		return nil, "", p.permit(err, permAccessApps)
	}
	var app *accessApp
	for i := range apps {
		if apps[i].Name == p.accessName("console") {
			if app != nil {
				return refuse("more than one application is named %s", p.accessName("console"))
			}
			app = &apps[i]
		}
	}
	switch {
	case app == nil:
		return refuse("the Access application %s is missing", p.accessName("console"))
	case app.Type != "self_hosted" || app.Domain != host:
		return refuse("the application's domain is not %s", host)
	case app.AUD != w.Aud:
		return refuse("the application's tag is not the one stored")
	}
	names := map[string]string{}
	for _, h := range pols {
		names[h.ID] = h.Name
	}
	people := 0
	seen := map[string]bool{}
	for _, ref := range app.Policies {
		n := names[ref.ID]
		switch {
		case seen[ref.ID]:
			return refuse("the application names a policy twice")
		case n == p.accessName("people"):
			people++
		case n == p.accessName("cli"):
		default:
			return refuse("the application has a policy that is not ours")
		}
		seen[ref.ID] = true
	}
	if people != 1 {
		return refuse("the application lacks the policy %s", p.accessName("people"))
	}
	keys, err = p.teamKeys(ctx, team)
	if err != nil {
		return nil, "", err
	}
	return keys, "", nil
}

// consoleRun is what one converge decided about the console.
type consoleRun struct {
	host string             // routed by this converge; "" when not
	ans  *sdk.ConsoleAnswer // the answer so far
	keys []sdk.AccessKey
}

// prepareConsole runs the proof and, only when it holds, adds the host to the
// request as an edge host. It sets p.preserve when Cloudflare did not answer,
// so that the host's route and record stay as they are. Called with p.mu held.
func (p *plugin) prepareConsole(ctx context.Context, r *sdk.EdgeRequest) *consoleRun {
	w := r.Console
	if w == nil {
		return nil
	}
	host := lower(strings.TrimSpace(w.Host))
	hosts := r.Hosts[:0:0]
	for _, h := range r.Hosts { // the host is never in Hosts; one that is gets the proof too
		if lower(strings.TrimSpace(h.Host)) != host {
			hosts = append(hosts, h)
		}
	}
	r.Hosts = hosts
	refused := func(why string) *consoleRun {
		return &consoleRun{ans: &sdk.ConsoleAnswer{Kind: sdk.EdgeKindRefused, Detail: clean(why)}}
	}
	switch {
	case !p.tunnelOn:
		return refused("the console needs the tunnel; " + rerun)
	case p.api == nil || p.accountID == "":
		return refused("this connection has no account yet: run connect; " + rerun)
	}
	keys, refusal, err := p.consoleProof(ctx, *w)
	switch {
	case err != nil && refusedByCloudflare(err):
		return refused(refusalText(err) + "; " + rerun)
	case err != nil:
		p.preserve = map[string]bool{host: true}
		return &consoleRun{ans: &sdk.ConsoleAnswer{Kind: sdk.EdgeKindPending, Error: clean(err.Error(), p.token)}}
	case refusal != "":
		return refused(refusal)
	}
	r.Hosts = append(r.Hosts, sdk.EdgeHost{Host: host})
	return &consoleRun{host: host, keys: keys}
}

// refusedByCloudflare is an answer that will not change by waiting: a 4xx
// other than 429 (a bad or lacking token, a missing permission). Transport
// errors, 5xx and 429 are "no answer": the keys and the route are kept.
func refusedByCloudflare(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != 429
}

// refusalText is the detail of such a refusal: the status and, for a 403, the
// permission; never the body of the answer.
func refusalText(err error) string {
	var ae *apiError
	if !errors.As(err, &ae) {
		return "Cloudflare refused the request"
	}
	if perm, _, ok := strings.Cut(err.Error(), ": cloudflare "); ok && forbidden(err) {
		return fmt.Sprintf("Cloudflare refused the request (HTTP %d): %s", ae.Status, perm)
	}
	return fmt.Sprintf("Cloudflare refused the request (HTTP %d)", ae.Status)
}

// finishConsole takes the host's answer out of the response and puts it into
// the console's answer.
func (p *plugin) finishConsole(c *consoleRun, res *sdk.EdgeResponse) {
	if c == nil {
		return
	}
	if c.host != "" {
		kept := res.Hosts[:0:0]
		for _, a := range res.Hosts {
			if a.Host != c.host {
				kept = append(kept, a)
				continue
			}
			switch a.Kind {
			case sdk.EdgeKindEdge:
				c.ans = &sdk.ConsoleAnswer{Kind: sdk.EdgeKindEdge, Detail: a.Detail, Keys: c.keys}
			case sdk.EdgeKindPending:
				c.ans = &sdk.ConsoleAnswer{Kind: sdk.EdgeKindPending, Detail: a.Detail}
			default:
				why := a.Error
				if why == "" {
					why = a.Detail
				}
				c.ans = &sdk.ConsoleAnswer{Kind: sdk.EdgeKindRefused, Detail: clean(why)}
			}
		}
		res.Hosts = kept
		if c.ans == nil {
			c.ans = &sdk.ConsoleAnswer{Kind: sdk.EdgeKindPending, Detail: "the host was not answered"}
		}
	}
	res.Console = c.ans
}
