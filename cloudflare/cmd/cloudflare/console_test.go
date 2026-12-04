package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/cloudflare/fakecf"
	"github.com/podos-org/podos-plugins/sdk"
)

const consoleHost = "podos.example.com"

type actResult struct {
	lines  []string
	set    map[string]string
	reveal map[string]string
	err    string
}

func (r actResult) text() string { return strings.Join(r.lines, "\n") + "\n" + r.err }

// act runs an action through the SDK's wire and keeps the last line's set and
// reveal, which sdktest's ActionResult does not return.
func (e *env) act(name string, args map[string]string) actResult {
	e.t.Helper()
	body, _ := json.Marshal(sdk.ActionRequest{Action: name, Args: args})
	resp, err := e.core.Raw(context.Background(), "POST", sdk.HookPrefix+"/action/"+name, nil, body)
	if err != nil {
		e.t.Fatal(err)
	}
	var out actResult
	sc := bufio.NewScanner(bytes.NewReader(resp.Body))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var l struct {
			sdk.ActionLine
			Line *string `json:"line"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			e.t.Fatalf("action %s: %v: %s", name, err, sc.Text())
		}
		switch {
		case l.Error != "":
			out.err = l.Error
		case l.Done:
			out.set, out.reveal = l.Set, l.Reveal
		case l.Line != nil:
			out.lines = append(out.lines, *l.Line)
		}
	}
	return out
}

func (e *env) tunnelIDOf() string {
	for _, tn := range e.fake.Tunnels() {
		if strings.HasPrefix(tn.Name, "podos-"+testServerID+"-") {
			return tn.ID
		}
	}
	return ""
}

func (e *env) routes() []string {
	var out []string
	for _, r := range e.fake.Ingress(e.tunnelIDOf()) {
		if h, _ := r["hostname"].(string); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func (e *env) hasRecord(host string) bool {
	for _, r := range e.fake.Records("example.com") {
		if r.Name == host && r.Type == "CNAME" {
			return true
		}
	}
	return false
}

// newConsoleEnv is a connected plugin with the tunnel on, a zone, a Zero
// Trust organization and the console host guarded in the fake.
func newConsoleEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.SetAccessOrg("acme")
	e.fake.GuardHost(consoleHost)
	if _, _, err := e.action("connect"); err != nil {
		t.Fatal(err)
	}
	return e
}

func onArgs(emails string, extra ...string) map[string]string {
	a := map[string]string{"state": "on", "host": consoleHost, "emails": emails}
	for i := 0; i+1 < len(extra); i += 2 {
		a[extra[i]] = extra[i+1]
	}
	return a
}

func (e *env) mustOn(emails string, extra ...string) actResult {
	e.t.Helper()
	r := e.act("console", onArgs(emails, extra...))
	if r.err != "" {
		e.t.Fatalf("console on: %s\n%s", r.err, r.text())
	}
	return r
}

func (e *env) want() *sdk.ConsoleWant {
	return &sdk.ConsoleWant{Host: consoleHost, Team: e.fake.AccessTeam(), Aud: e.fake.AppAud("podos-" + testServerID + "-console")}
}

func (e *env) convergeWith(c *sdk.ConsoleWant, hosts ...string) sdk.EdgeResponse {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID, Console: c}
	for _, h := range hosts {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"})
	}
	res, err := e.core.EdgeConverge(context.Background(), req)
	if err != nil {
		e.t.Fatalf("converge: %v", err)
	}
	return res
}

func (e *env) mustEdge() sdk.EdgeResponse {
	e.t.Helper()
	res := e.convergeWith(e.want())
	if res.Console == nil || res.Console.Kind != sdk.EdgeKindPending && res.Console.Kind != sdk.EdgeKindEdge {
		e.t.Fatalf("console answer: %+v", res.Console)
	}
	if res.Console.Kind == sdk.EdgeKindPending { // made now: seen at the next converge
		e.p.mu.Lock()
		e.p.cache = cacheEntry{}
		e.p.mu.Unlock()
		res = e.convergeWith(e.want())
	}
	if res.Console == nil || res.Console.Kind != sdk.EdgeKindEdge || len(res.Console.Keys) != 1 {
		e.t.Fatalf("console answer: %+v", res.Console)
	}
	return res
}

func TestConsoleOnTwice(t *testing.T) {
	e := newConsoleEnv(t)
	r1 := e.mustOn("Me@Example.com, you@example.com")
	t.Logf("first:\n%s", r1.text())
	for _, w := range []string{"organization: acme.cloudflareaccess.com", "identity provider: one-time PIN, made",
		"policy podos-" + testServerID + "-people: made", "policy podos-" + testServerID + "-hooks: made",
		"application podos-" + testServerID + "-hooks: made (podos.example.com/hooks/git)",
		"application podos-" + testServerID + "-console: made (podos.example.com)"} {
		if !strings.Contains(r1.text(), w) {
			t.Errorf("first run lacks %q", w)
		}
	}
	if r1.set["access_team"] != "acme.cloudflareaccess.com" || r1.set["access_aud"] != e.fake.AppAud("podos-"+testServerID+"-console") || r1.set["access_aud"] == "" || r1.set["access_cli_id"] != "" {
		t.Fatalf("set: %v", r1.set)
	}
	if len(r1.reveal) != 0 {
		t.Fatalf("a reveal without a token: %v", r1.reveal)
	}
	if len(e.fake.AccessApps()) != 2 || len(e.fake.AccessPolicies()) != 2 || len(e.fake.AccessIdPs()) != 1 || len(e.fake.AccessTokens()) != 0 {
		t.Fatalf("objects: %d apps, %d policies, %d idps, %d tokens", len(e.fake.AccessApps()), len(e.fake.AccessPolicies()), len(e.fake.AccessIdPs()), len(e.fake.AccessTokens()))
	}
	if e.routes() != nil && len(e.routes()) != 0 || e.hasRecord(consoleHost) {
		t.Fatal("the action wrote a route or a record")
	}
	// The e-mails are lower-cased and sorted into the policy.
	pol := e.fake.AccessPolicies()
	if !strings.Contains(toJSON(pol), "me@example.com") || strings.Contains(toJSON(pol), "Me@") {
		t.Fatalf("policies: %s", toJSON(pol))
	}

	r2 := e.mustOn("me@example.com,you@example.com")
	t.Logf("second:\n%s", r2.text())
	if strings.Contains(r2.text(), ": made") || strings.Contains(r2.text(), ": updated") {
		t.Fatalf("the second run changed something:\n%s", r2.text())
	}
	if r2.set["access_aud"] != r1.set["access_aud"] || len(e.fake.AccessApps()) != 2 || len(e.fake.AccessPolicies()) != 2 {
		t.Fatalf("the second run made another object: %v", r2.set)
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestConsoleEmailsChanged(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("a@example.com")
	r := e.mustOn("b@example.com,c@example.com")
	if !strings.Contains(r.text(), "policy podos-"+testServerID+"-people: updated") {
		t.Fatalf("the policy was not updated:\n%s", r.text())
	}
	pol := toJSON(e.fake.AccessPolicies())
	if strings.Contains(pol, "a@example.com") || !strings.Contains(pol, "b@example.com") || !strings.Contains(pol, "c@example.com") {
		t.Fatalf("policies: %s", pol)
	}
	if len(e.fake.AccessPolicies()) != 2 {
		t.Fatal("a policy was made again")
	}
	for _, bad := range []string{"", "not-an-address", "A <a@b.example>", strings.Repeat("x@example.com,", 1) + strings.Repeat("y", 300) + "@example.com"} {
		if r := e.act("console", onArgs(bad)); r.err == "" {
			t.Errorf("emails %q were taken", bad)
		}
	}
}

func TestConsoleServiceToken(t *testing.T) {
	e := newConsoleEnv(t)
	cliName := "podos-" + testServerID + "-cli"
	r := e.mustOn("me@example.com", "cli", "on")
	t.Logf("cli on:\n%s", r.text())
	id, secret := r.reveal["access_id"], r.reveal["access_secret"]
	if id == "" || secret == "" || len(r.reveal) != 2 {
		t.Fatalf("reveal: %v", r.reveal)
	}
	if strings.Contains(r.text(), secret) || strings.Contains(r.text(), id) {
		t.Fatal("the secret or the id of the token is in a line")
	}
	if r.set["access_cli_id"] != id {
		t.Fatalf("set: %v", r.set)
	}
	if !strings.Contains(toJSON(e.fake.AccessPolicies()), `"decision":"non_identity"`) || len(e.fake.AccessTokens()) != 1 {
		t.Fatalf("policies %s tokens %d", toJSON(e.fake.AccessPolicies()), len(e.fake.AccessTokens()))
	}
	if !strings.Contains(toJSON(e.fake.AccessApps()), policyID(e, "cli")) {
		t.Fatalf("the console application does not name the cli policy: %s", toJSON(e.fake.AccessApps()))
	}

	// Again: kept, no secret, and it says why.
	r = e.mustOn("me@example.com", "cli", "on")
	if len(r.reveal) != 0 || r.set["access_cli_id"] != id || !strings.Contains(r.text(), "cannot be read again") ||
		strings.Contains(r.text(), ": made") || strings.Contains(r.text(), ": updated") {
		t.Fatalf("second run: reveal %v set %v\n%s", r.reveal, r.set, r.text())
	}

	// new_token: made again, the policy follows.
	r = e.mustOn("me@example.com", "cli", "on", "new_token", "1")
	if r.reveal["access_id"] == "" || r.reveal["access_id"] == id || r.reveal["access_secret"] == secret || len(e.fake.AccessTokens()) != 1 {
		t.Fatalf("new token: %v, %d tokens", r.reveal, len(e.fake.AccessTokens()))
	}
	if !strings.Contains(r.text(), "policy "+cliName+": updated") || r.set["access_cli_id"] != r.reveal["access_id"] {
		t.Fatalf("the policy did not follow the new token:\n%s\n%v", r.text(), r.set)
	}

	// cli off: the token and its policy go, the application keeps the people.
	r = e.mustOn("me@example.com")
	if len(e.fake.AccessTokens()) != 0 || len(e.fake.AccessPolicies()) != 2 || strings.Contains(toJSON(e.fake.AccessApps()), `"precedence":2`) || r.set["access_cli_id"] != "" {
		t.Fatalf("cli off: %d tokens, %d policies, set %v", len(e.fake.AccessTokens()), len(e.fake.AccessPolicies()), r.set)
	}
	if !strings.Contains(r.text(), "service token "+cliName+": removed") {
		t.Fatalf("no line for the removal:\n%s", r.text())
	}
}

func TestConsoleNoOrganizationAndPermissions(t *testing.T) {
	e := newConsoleEnv(t)
	e.fake.SetAccessOrg("")
	r := e.act("console", onArgs("me@example.com"))
	if !strings.Contains(r.err, "https://one.dash.cloudflare.com") || !strings.Contains(r.err, "Zero Trust") {
		t.Fatalf("error: %q", r.err)
	}
	if len(e.fake.AccessApps())+len(e.fake.AccessPolicies())+len(e.fake.AccessIdPs()) != 0 {
		t.Fatal("something was made without an organization")
	}
	e.fake.SetAccessOrg("acme")
	for perm, name := range map[string]string{
		fakecf.PermAccessApps:   "Account, Access: Apps and Policies, Edit",
		fakecf.PermAccessOrg:    "Account, Access: Organizations, Identity Providers, and Groups, Edit",
		fakecf.PermAccessTokens: "Account, Access: Service Tokens, Edit",
	} {
		e.fake.Deny(perm, true)
		r := e.act("console", onArgs("me@example.com", "cli", "on"))
		if !strings.Contains(r.err, name) {
			t.Errorf("deny %s: error %q does not name %q", perm, r.err, name)
		}
		e.fake.Deny(perm, false)
	}
}

func TestConsoleConvergeOrderAndProof(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com")
	if len(e.routes()) != 0 {
		t.Fatal("route before the converge")
	}
	res := e.mustEdge()
	if len(res.Hosts) != 0 {
		t.Fatalf("the console host is in Hosts: %+v", res.Hosts)
	}
	if got := e.routes(); len(got) != 1 || got[0] != consoleHost || !e.hasRecord(consoleHost) {
		t.Fatalf("routes %v, record %v", got, e.hasRecord(consoleHost))
	}
	k := res.Console.Keys[0]
	if k.Kid == "" || k.N == "" || k.E == "" {
		t.Fatalf("key: %+v", k)
	}
	if e.fake.CertsSawAuth() {
		t.Fatal("the API token went to the team's host")
	}
	if v := e.fake.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
	// Other hosts still work beside it.
	res = e.convergeWith(e.want(), "app.example.com")
	if len(res.Hosts) != 1 || res.Hosts[0].Host != "app.example.com" || res.Console.Kind != sdk.EdgeKindEdge {
		t.Fatalf("%+v %+v", res.Hosts, res.Console)
	}
	if len(e.routes()) != 2 {
		t.Fatalf("routes %v", e.routes())
	}
	// The same converge again changes nothing.
	e.fake.ResetCalls()
	e.convergeWith(e.want(), "app.example.com")
	for _, c := range e.fake.Calls() {
		if c.Method != "GET" {
			t.Fatalf("a quiet converge wrote: %s %s", c.Method, c.Path)
		}
	}
}

// deviations: each makes the proof fail; the route and the record of the host
// are removed, and `on` again brings it back.
func TestConsoleProofDeviations(t *testing.T) {
	app := "podos-" + testServerID + "-console"
	cases := []struct {
		name string
		do   func(e *env, w *sdk.ConsoleWant)
	}{
		{"application deleted", func(e *env, _ *sdk.ConsoleWant) { e.fake.DeleteAccessApp(app) }},
		{"domain edited", func(e *env, _ *sdk.ConsoleWant) {
			e.fake.EditAccessApp(app, func(a map[string]any) { a["domain"] = "other.example.com" })
		}},
		{"aud differs", func(_ *env, w *sdk.ConsoleWant) { w.Aud = "0000" }},
		{"team differs", func(_ *env, w *sdk.ConsoleWant) { w.Team = "other.cloudflareaccess.com" }},
		{"team is not a team host", func(_ *env, w *sdk.ConsoleWant) { w.Team = "acme.example.com" }},
		{"foreign policy", func(e *env, _ *sdk.ConsoleWant) {
			hooks := policyID(e, "hooks")
			e.fake.EditAccessApp(app, func(a map[string]any) {
				a["policies"] = append(a["policies"].([]any), map[string]any{"id": hooks, "precedence": 9})
			})
		}},
		{"people policy dropped", func(e *env, _ *sdk.ConsoleWant) {
			hooks := policyID(e, "hooks")
			e.fake.EditAccessApp(app, func(a map[string]any) {
				a["policies"] = []any{map[string]any{"id": hooks, "precedence": 1}}
			})
		}},
		{"organization gone", func(e *env, _ *sdk.ConsoleWant) { e.fake.SetAccessOrg("") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newConsoleEnv(t)
			e.mustOn("me@example.com")
			e.mustEdge()
			w := e.want()
			c.do(e, w)
			e.p.mu.Lock()
			e.p.cache = cacheEntry{}
			e.p.mu.Unlock()
			res := e.convergeWith(w)
			a := res.Console
			if a == nil || a.Kind != sdk.EdgeKindRefused || !strings.HasSuffix(a.Detail, "run 'podos cloudflare console on' again") || len(a.Keys) != 0 {
				t.Fatalf("answer: %+v", a)
			}
			if len(e.routes()) != 0 || e.hasRecord(consoleHost) {
				t.Fatalf("the route or the record stays: %v %v", e.routes(), e.hasRecord(consoleHost))
			}
			if v := e.fake.Violations(); len(v) != 0 {
				t.Fatalf("violations: %v", v)
			}
			if c.name == "organization gone" {
				e.fake.SetAccessOrg("acme")
			}
			if c.name == "team is not a team host" || c.name == "team differs" || c.name == "aud differs" {
				return
			}
			e.mustOn("me@example.com")
			e.mustEdge()
			if len(e.routes()) != 1 {
				t.Fatalf("not back after on: %v", e.routes())
			}
		})
	}
}

func policyID(e *env, kind string) string {
	for _, p := range e.fake.AccessPolicies() {
		if p["name"] == "podos-"+testServerID+"-"+kind {
			return p["id"].(string)
		}
	}
	return ""
}

func TestConsoleConvergeCloudflareDown(t *testing.T) {
	for _, tc := range []struct {
		name string
		down func(e *env) func()
	}{
		{"access api", func(e *env) func() {
			e.fake.FailAccess(502) // a 403 is a refusal, not "no answer" (see console_fix_test.go)
			return func() { e.fake.FailAccess(0) }
		}},
		{"certs", func(e *env) func() {
			e.fake.SetCertsFail(true)
			return func() { e.fake.SetCertsFail(false) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newConsoleEnv(t)
			e.mustOn("me@example.com")
			e.mustEdge()
			e.convergeWith(e.want(), "app.example.com")
			up := tc.down(e)
			e.p.mu.Lock()
			e.p.cache = cacheEntry{}
			e.p.mu.Unlock()
			res := e.convergeWith(e.want(), "app.example.com")
			a := res.Console
			if a == nil || a.Error == "" || a.Kind == sdk.EdgeKindEdge || len(a.Keys) != 0 {
				t.Fatalf("answer: %+v", a)
			}
			if len(e.routes()) != 2 || !e.hasRecord(consoleHost) {
				t.Fatalf("a route or the record was touched: %v", e.routes())
			}
			up()
			e.mustEdge()
		})
	}
}

func TestConsoleNoRouteWithoutProofAndFormerHost(t *testing.T) {
	e := newConsoleEnv(t)
	// Nothing made yet: the proof refuses and nothing is routed.
	res := e.convergeWith(&sdk.ConsoleWant{Host: consoleHost, Team: "acme.cloudflareaccess.com", Aud: "x"})
	if res.Console == nil || res.Console.Kind != sdk.EdgeKindRefused || len(e.routes()) != 0 || e.hasRecord(consoleHost) {
		t.Fatalf("%+v %v", res.Console, e.routes())
	}
	e.mustOn("me@example.com")
	e.mustEdge()
	// Console nil: the former host goes like any host no longer asked.
	res = e.convergeWith(nil)
	if res.Console != nil || len(e.routes()) != 0 || e.hasRecord(consoleHost) {
		t.Fatalf("console %+v routes %v", res.Console, e.routes())
	}
	if v := e.fake.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
}

// The fake's guard is what the order assertions rest on: a route written for
// a guarded host without an application is a violation.
func TestFakeGuardSeesRouteWithoutApplication(t *testing.T) {
	e := newConsoleEnv(t)
	e.converge(consoleHost)
	if v := e.fake.Violations(); len(v) == 0 {
		t.Fatal("the guard did not see a route made without an application")
	}
}

func TestConsoleOff(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com", "cli", "on")
	e.mustEdge()
	e.convergeWith(e.want(), "app.example.com")
	r := e.act("console", map[string]string{"state": "off", "host": consoleHost})
	if r.err != "" {
		t.Fatalf("off: %s\n%s", r.err, r.text())
	}
	t.Logf("off:\n%s", r.text())
	if len(e.fake.AccessApps())+len(e.fake.AccessPolicies())+len(e.fake.AccessTokens()) != 0 {
		t.Fatal("Access objects stay")
	}
	if got := e.routes(); len(got) != 1 || got[0] != "app.example.com" || e.hasRecord(consoleHost) {
		t.Fatalf("routes %v record %v", got, e.hasRecord(consoleHost))
	}
	if len(e.fake.AccessIdPs()) != 1 || !strings.Contains(r.lines[len(r.lines)-1], "stays: the identity provider") {
		t.Fatalf("last line: %q", r.lines[len(r.lines)-1])
	}
	if v := e.fake.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
	// Again: nothing of ours, no error.
	if r := e.act("console", map[string]string{"state": "off", "host": consoleHost}); r.err != "" {
		t.Fatalf("second off: %s", r.err)
	}
}

func TestConsoleOffFailedStepDoesNotStopTheRest(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com", "cli", "on")
	e.mustEdge()
	e.fake.Deny(fakecf.PermAccessTokens, true)
	r := e.act("console", map[string]string{"state": "off", "host": consoleHost})
	if !strings.Contains(r.err, "stays") || !strings.Contains(r.err, "service token") {
		t.Fatalf("error: %q", r.err)
	}
	if len(e.fake.AccessApps()) != 0 || len(e.fake.AccessPolicies()) != 0 || len(e.routes()) != 0 || e.hasRecord(consoleHost) {
		t.Fatal("a failed step stopped the rest")
	}
	if len(e.fake.AccessTokens()) != 1 {
		t.Fatal("the denied token was removed")
	}
}

func TestConsoleDisconnect(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com", "cli", "on")
	e.mustEdge()
	lines, _, err := e.action("disconnect")
	if err != nil {
		t.Fatalf("disconnect: %v\n%v", err, lines)
	}
	if len(e.fake.AccessApps())+len(e.fake.AccessPolicies())+len(e.fake.AccessTokens()) != 0 || e.hasRecord(consoleHost) || len(e.fake.Tunnels()) != 0 {
		t.Fatal("something stays after disconnect")
	}
	if v := e.fake.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
}

// A token without the Access permissions disconnects as before.
func TestDisconnectWithoutAccessPermissions(t *testing.T) {
	e := newConsoleEnv(t)
	e.fake.Deny(fakecf.PermAccessApps, true)
	e.fake.Deny(fakecf.PermAccessTokens, true)
	e.fake.Deny(fakecf.PermAccessOrg, true)
	lines, _, err := e.action("disconnect")
	if err != nil {
		t.Fatalf("disconnect: %v\n%v", err, lines)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "Access was not looked at") {
		t.Fatalf("no line about Access:\n%v", lines)
	}
}

func TestConsoleNeedsTunnelAndValidArgs(t *testing.T) {
	e := newConsoleEnv(t)
	for _, a := range []map[string]string{
		{"state": "maybe"},
		onArgs("me@example.com", "host", "*.example.com"),
		onArgs("me@example.com", "host", ""),
	} {
		if r := e.act("console", a); r.err == "" {
			t.Errorf("args %v were taken", a)
		}
	}
	// Tunnel off: the converge answers refused, never routes.
	off := newEnv(t, envOpts{tunnel: "off"})
	off.fake.AddZone("example.com", "acct1")
	res := off.convergeWith(&sdk.ConsoleWant{Host: consoleHost, Team: "acme.cloudflareaccess.com", Aud: "x"})
	if res.Console == nil || res.Console.Kind != sdk.EdgeKindRefused {
		t.Fatalf("%+v", res.Console)
	}
}

// The team's keys are fetched with a client that has no token at all.
func TestPlainClientSendsNoAuthorization(t *testing.T) {
	e := newConsoleEnv(t)
	e.mustOn("me@example.com")
	e.p.mu.Lock()
	keys, err := e.p.teamKeys(context.Background(), e.fake.AccessTeam())
	e.p.mu.Unlock()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v err %v", keys, err)
	}
	if e.fake.CertsSawAuth() {
		t.Fatal("the fake saw an Authorization header")
	}
	// A request that does carry a header is refused by the fake (400), so the
	// check above would fail if the plugin ever sent one.
	req, _ := http.NewRequest("GET", e.fake.CertsURL(), nil)
	req.Header.Set("Authorization", "Bearer x")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 400 || !e.fake.CertsSawAuth() {
		t.Fatalf("the fake does not refuse a header: %v %v", resp, err)
	}
	resp.Body.Close()
}
