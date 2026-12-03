package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/cloudflare/fakecf"
)

// TestWholePlugin runs the plugin as the core would: hello, connect, a
// converge of five hosts that covers every kind, a host leaving, a foreign
// record left alone, status and disconnect, against the fake Cloudflare and a
// stub cloudflared.
func TestWholePlugin(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.fake.AddZone("example.com", "acct1")
	e.fake.AddZone("other.org", "acct1")
	// Not ours: a record by hand, and a CNAME that copied our comment but
	// points somewhere else (R7: the comment alone is not a mark).
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "taken.example.com", Content: "192.0.2.7"})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "CNAME", Name: "trap.example.com", Content: "someone-else.cfargotunnel.com",
		Proxied: true, Comment: "podos:" + testServerID})
	otherTunnel := e.fake.AddTunnel("acct1", "podos-"+otherServer+"-default")
	e.fake.AddRecord("other.org", fakecf.Record{Type: "CNAME", Name: "old.other.org", Content: otherTunnel.ID + ".cfargotunnel.com",
		Proxied: true, Comment: "podos:" + otherServer})
	foreign := func() []fakecf.Record {
		var out []fakecf.Record
		for _, z := range []string{"example.com", "other.org"} {
			for _, r := range e.fake.Records(z) {
				if r.Comment != "podos:"+testServerID || r.Name == "trap.example.com" {
					out = append(out, r)
				}
			}
		}
		return out
	}
	foreignBefore := foreign()

	// connect
	lines, set, err := e.action("connect")
	if err != nil {
		t.Fatalf("connect: %v\n%v", err, lines)
	}
	t.Logf("connect lines:\n  %s", strings.Join(lines, "\n  "))
	tunnels := e.fake.Tunnels()
	var mine fakecf.Tunnel
	for _, tn := range tunnels {
		if tn.Name == "podos-"+testServerID+"-project-shop" {
			mine = tn
		}
	}
	if mine.ID == "" || mine.ConfigSrc != "cloudflare" {
		t.Fatalf("the tunnel was not made as asked: %+v", tunnels)
	}
	if set["tunnel_id"] != mine.ID || set["account_id"] != "acct1" || set["zones"] != "example.com,other.org" {
		t.Fatalf("set: %v", set)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "leftover tunnel of another server id: podos-"+otherServer) ||
		!strings.Contains(strings.Join(lines, "\n"), "leftover record of another server id: old.other.org") {
		t.Fatalf("leftovers are not listed: %v", lines)
	}
	if len(e.fake.Tunnels()) != 2 || len(e.fake.Records("other.org")) != 1 {
		t.Fatal("connect removed a leftover")
	}

	// cloudflared: how it was started
	rep := e.waitReport()
	wantArgs := []string{"tunnel", "--no-autoupdate", "--edge-ip-version", "4", "--metrics", e.p.opts.metricsAddr, "run"}
	if !reflect.DeepEqual(rep.Args, wantArgs) {
		t.Fatalf("cloudflared args: %v", rep.Args)
	}
	if rep.Token != "fake-tunnel-token-"+mine.ID || rep.TokenMode != "-rw-------" {
		t.Fatalf("token file: mode %q, content matches %v", rep.TokenMode, rep.Token == "fake-tunnel-token-"+mine.ID)
	}
	if len(rep.SocketFDs) != 0 {
		t.Fatalf("cloudflared inherited socket descriptors %v", rep.SocketFDs)
	}
	for _, v := range append(rep.Env, rep.Args...) {
		if strings.Contains(v, apiToken) || strings.Contains(v, rep.Token) && !strings.HasPrefix(v, "TUNNEL_TOKEN_FILE=") && v != "" {
			t.Fatalf("a secret is in the child's environment or arguments: %.20s...", v)
		}
	}

	// converge: five hosts, every kind
	hosts := []string{"app.example.com", "a.b.example.com", "taken.example.com", "x.nozone.net", "trap.example.com"}
	first := e.converge(hosts...)
	if got := kinds(first); got != "app.example.com=pending a.b.example.com=refused taken.example.com=outside x.nozone.net=outside trap.example.com=outside" {
		t.Fatalf("first converge: %s", got)
	}
	if !strings.Contains(first[1].Error, "one level") || !strings.Contains(first[1].Error, "example.com") {
		t.Fatalf("the refusal must say what to do: %q", first[1].Error)
	}
	second := e.converge(hosts...)
	if got := kinds(second); !strings.HasPrefix(got, "app.example.com=edge ") {
		t.Fatalf("second converge: %s", got)
	}
	var app *fakecf.Record
	for _, r := range e.fake.Records("example.com") {
		if r.Name == "app.example.com" {
			r := r
			app = &r
		}
	}
	if app == nil || app.Type != "CNAME" || !app.Proxied || app.Content != mine.ID+".cfargotunnel.com" || app.Comment != "podos:"+testServerID {
		t.Fatalf("the record of app: %+v", app)
	}
	wantIngress := []map[string]any{{"hostname": "app.example.com", "service": "http://" + edgeTarget}, {"service": "http_status:404"}}
	if got := e.fake.Ingress(mine.ID); !reflect.DeepEqual(got, wantIngress) {
		t.Fatalf("ingress: %v", got)
	}
	if !reflect.DeepEqual(foreign(), foreignBefore) {
		t.Fatalf("a record that is not ours was changed: %v", foreign())
	}

	// at rest: the same request again costs (almost) no calls
	e.fake.ResetCalls()
	for i := 0; i < 10; i++ {
		e.converge(hosts...)
	}
	if n := e.fake.CallCount(); n > 5 {
		t.Fatalf("%d calls for ten repeated converges at rest", n)
	}

	// a host leaves, the apex comes: the record goes before the route, and
	// nothing foreign is touched
	e.fake.ResetCalls()
	third := e.converge("example.com", "taken.example.com", "trap.example.com")
	if got := kinds(third); got != "example.com=pending taken.example.com=outside trap.example.com=outside" {
		t.Fatalf("third converge: %s", got)
	}
	var order []string
	for _, c := range e.fake.Calls() {
		switch {
		case c.Method == "DELETE" && strings.Contains(c.Path, "dns_records"):
			order = append(order, "delete record")
		case c.Method == "PUT" && strings.HasSuffix(c.Path, "configurations"):
			order = append(order, "put routes")
		case c.Method == "POST" && strings.HasSuffix(c.Path, "dns_records"):
			order = append(order, "create record")
		}
	}
	if strings.Join(order, ",") != "delete record,put routes,create record" {
		t.Fatalf("order of changes: %v", order)
	}
	_ = e.converge("example.com", "taken.example.com", "trap.example.com")
	for _, r := range e.fake.Records("example.com") {
		if r.Name == "app.example.com" {
			t.Fatal("the record of the host that left is still there")
		}
	}
	wantIngress[0]["hostname"] = "example.com"
	if got := e.fake.Ingress(mine.ID); !reflect.DeepEqual(got, wantIngress) {
		t.Fatalf("ingress after the host left: %v", got)
	}
	if !reflect.DeepEqual(foreign(), foreignBefore) {
		t.Fatal("a record that is not ours was changed or deleted")
	}

	// status
	lines, _, err = e.action("status")
	if err != nil {
		t.Fatal(err)
	}
	st := strings.Join(lines, "\n")
	for _, want := range []string{"token: valid", "zones: example.com, other.org", "4 connection(s)", "last error: none"} {
		if !strings.Contains(st, want) {
			t.Fatalf("status lacks %q:\n%s", want, st)
		}
	}

	// disconnect, with the connections live and code 1022 twice
	e.fake.SetConnections(mine.ID, 3)
	e.fake.Fail1022(2)
	lines, _, err = e.action("disconnect")
	if err != nil {
		t.Fatalf("disconnect: %v\n%v", err, lines)
	}
	t.Logf("disconnect lines:\n  %s", strings.Join(lines, "\n  "))
	for _, tn := range e.fake.Tunnels() {
		if tn.ID == mine.ID {
			t.Fatal("the tunnel is still there")
		}
	}
	for _, r := range e.fake.Records("example.com") {
		if r.Name == "example.com" && r.Type == "CNAME" {
			t.Fatal("our record is still there")
		}
	}
	if !reflect.DeepEqual(foreign(), foreignBefore) || len(e.fake.Tunnels()) != 1 || len(e.fake.Records("other.org")) != 1 {
		t.Fatal("disconnect removed something that is not ours")
	}

	// no secret anywhere
	all := strings.Join(lines, "\n") + st + first[0].Detail + first[1].Error + e.run.Log()
	for _, c := range e.fake.Calls() {
		all += c.Path + c.Query + c.Body
	}
	if strings.Contains(all, apiToken) || strings.Contains(all, "fake-tunnel-token-") {
		t.Fatal("a token is in a line, a log or a request URL or body")
	}
}
