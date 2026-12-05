package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

var ourMark = "ulvo:" + testServerID + ":" + connectionID

func (e *env) convergeAt(addr string, hosts ...string) []sdk.EdgeAnswer {
	e.t.Helper()
	req := sdk.EdgeRequest{ServerID: testServerID, Address: addr}
	for _, h := range hosts {
		req.Hosts = append(req.Hosts, sdk.EdgeHost{Host: h, Project: "shop", Environment: "prod"})
	}
	res, err := e.core.EdgeConverge(context.Background(), req)
	if err != nil {
		e.t.Fatalf("converge %v: %v", hosts, err)
	}
	return res.Hosts
}

func offEnv(t *testing.T, zones ...string) *env {
	t.Helper()
	e := newEnv(t, envOpts{tunnel: "off"})
	if len(zones) == 0 {
		zones = []string{"example.com"}
	}
	for _, z := range zones {
		e.fake.AddZone(z, "acct1")
	}
	return e
}

func (e *env) recordOf(zone, name, typ string) (fakecf.Record, bool) {
	for _, r := range e.fake.Records(zone) {
		if r.Name == name && r.Type == typ {
			return r, true
		}
	}
	return fakecf.Record{}, false
}

func wantAnswer(t *testing.T, got []sdk.EdgeAnswer, i int, kind, detail string) {
	t.Helper()
	if got[i].Kind != kind || (detail != "" && !strings.Contains(got[i].Detail, detail)) {
		t.Fatalf("answer %d: %+v; want kind %s, detail containing %q", i, got[i], kind, detail)
	}
}

func TestHelloListsItsPointsAndTheConnectionID(t *testing.T) {
	e := offEnv(t)
	h := e.core.Hellos()
	if len(h) == 0 || strings.Join(h[0].ExtensionPoints, ",") != "edge,dns,certificates,login,edge-rules,cache,storage" {
		t.Fatalf("hello: %+v", h)
	}
	if e.p.connID != connectionID {
		t.Fatalf("connection id %q", e.p.connID)
	}
}

func TestMissingRecordIsMadeProxiedAndAnsweredPendingThenProxied(t *testing.T) {
	e := offEnv(t)
	got := e.convergeAt(serverAddr, "app.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindPending, "")
	r, ok := e.recordOf("example.com", "app.example.com", "A")
	if !ok || r.Content != serverAddr || !r.Proxied || r.TTL != 1 || r.Comment != ourMark+":"+serverAddr {
		t.Fatalf("record: %+v", r)
	}
	got = e.convergeAt(serverAddr, "app.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindProxied, "record made by Ulvo")
	if n := len(e.fake.Records("example.com")); n != 1 {
		t.Fatalf("%d records", n)
	}
}

func TestOnlyOtherTypesCountAsNoRecord(t *testing.T) {
	e := offEnv(t)
	e.fake.AddRecord("example.com", fakecf.Record{Type: "TXT", Name: "app.example.com", Content: "v=spf1 -all"})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "MX", Name: "app.example.com", Content: "mail.example.com"})
	wantAnswer(t, e.convergeAt(serverAddr, "app.example.com"), 0, sdk.EdgeKindPending, "")
	if _, ok := e.recordOf("example.com", "app.example.com", "A"); !ok {
		t.Fatal("no A record was made")
	}
}

func TestOurRecordKeepsItsGreyCloudAndFollowsTheAddress(t *testing.T) {
	e := offEnv(t)
	e.convergeAt(serverAddr, "app.example.com")
	r, _ := e.recordOf("example.com", "app.example.com", "A")
	e.fake.Patch(r.ID, func(r *fakecf.Record) { r.Proxied = false }) // the user, in the dashboard
	got := e.convergeAt(serverAddr, "app.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindDirect, "record made by Ulvo")
	if r, _ = e.recordOf("example.com", "app.example.com", "A"); r.Proxied {
		t.Fatal("the grey cloud was turned on again")
	}
	// A new address moves content and comment together, never the cloud.
	e.fake.ResetCalls()
	got = e.convergeAt("203.0.113.99", "app.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindDirect, "record made by Ulvo")
	r, _ = e.recordOf("example.com", "app.example.com", "A")
	if r.Content != "203.0.113.99" || r.Comment != ourMark+":203.0.113.99" || r.Proxied {
		t.Fatalf("after the move: %+v", r)
	}
	patches := 0
	for _, c := range e.fake.Calls() {
		if c.Method == "PATCH" {
			patches++
			if strings.Contains(c.Body, "proxied") {
				t.Fatalf("the move wrote proxied: %s", c.Body)
			}
		}
	}
	if patches != 1 {
		t.Fatalf("%d patches", patches)
	}
	// After a restart (a new plugin, no memory) the record is still ours.
	e.p.hostState = nil
	got = e.convergeAt("203.0.113.5", "app.example.com")
	if r, _ = e.recordOf("example.com", "app.example.com", "A"); r.Content != "203.0.113.5" {
		t.Fatalf("not moved: %+v %+v", r, got)
	}
}

func TestRecordsThatAreNotOursAreNeverTouched(t *testing.T) {
	e := offEnv(t)
	other := "ulvo:" + otherServer + ":" + connectionID
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "hand.example.com", Content: "198.51.100.1", Proxied: true})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "grey.example.com", Content: "198.51.100.2"})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "AAAA", Name: "six.example.com", Content: "2001:db8::1", Proxied: true})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "CNAME", Name: "cn.example.com", Content: "x.example.net"})
	// our comment, but the content was changed by hand: no longer ours
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "edit.example.com", Content: "198.51.100.3", Comment: ourMark + ":" + serverAddr})
	// another server's mark, another connection's mark, the 14a form
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "srv.example.com", Content: serverAddr, Comment: other + ":" + serverAddr})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "con.example.com", Content: serverAddr,
		Comment: "ulvo:" + testServerID + ":someone-else:" + serverAddr})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "old.example.com", Content: serverAddr, Comment: "ulvo:" + testServerID})
	e.fake.AddRecord("example.com", fakecf.Record{Type: "NS", Name: "sub.example.com", Content: "ns1.example.net"})
	before := e.fake.Records("example.com")
	hosts := []string{"hand.example.com", "grey.example.com", "six.example.com", "cn.example.com", "edit.example.com",
		"srv.example.com", "con.example.com", "old.example.com", "sub.example.com"}
	got := e.convergeAt(serverAddr, hosts...)
	// C4: a grey A record of another address (grey, edit) is outside; one that
	// holds this server's address (srv, con, old) stays direct.
	want := []string{"proxied", "outside", "proxied", "direct", "outside", "direct", "direct", "direct", "outside"}
	details := map[string]string{
		"hand.example.com": "record not made by Ulvo", "six.example.com": "record not made by Ulvo",
		"cn.example.com": "record not made by Ulvo", "srv.example.com": "record not made by Ulvo",
		"con.example.com": "record not made by Ulvo", "old.example.com": "record not made by Ulvo",
		"grey.example.com": "record not made by Ulvo points to another address",
		"edit.example.com": "record not made by Ulvo points to another address",
	}
	for i, k := range want {
		wantAnswer(t, got, i, k, "")
		if d, ok := details[hosts[i]]; ok && got[i].Detail != d {
			t.Fatalf("%s: detail %q", hosts[i], got[i].Detail)
		}
	}
	after := e.fake.Records("example.com")
	if fmt.Sprint(before) != fmt.Sprint(after) {
		t.Fatalf("records changed:\n%v\n%v", before, after)
	}
	if n := e.writes(); n != 0 {
		t.Fatalf("%d writes", n)
	}
}

func (e *env) writes() int {
	n := 0
	for _, c := range e.fake.Calls() {
		if c.Method != "GET" {
			n++
		}
	}
	return n
}

func TestWildcardIsARecordNamedWithTheStarAndRefusedThroughTheTunnel(t *testing.T) {
	e := offEnv(t)
	wantAnswer(t, e.convergeAt(serverAddr, "*.example.com"), 0, sdk.EdgeKindPending, "")
	r, ok := e.recordOf("example.com", "*.example.com", "A")
	if !ok || r.Comment != ourMark+":"+serverAddr {
		t.Fatalf("%+v", r)
	}
	wantAnswer(t, e.convergeAt(serverAddr, "*.example.com"), 0, sdk.EdgeKindProxied, "")
	// by hand: left alone
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "*.hand.example.com", Content: "198.51.100.9"})
	wantAnswer(t, e.convergeAt(serverAddr, "*.hand.example.com"), 0, sdk.EdgeKindOutside, "not made by Ulvo")

	on := newEnv(t, envOpts{})
	on.fake.AddZone("example.com", "acct1")
	if _, _, err := on.action("connect"); err != nil {
		t.Fatal(err)
	}
	got := on.converge("*.example.com", "app.example.com")
	if got[0].Kind != sdk.EdgeKindRefused || got[0].Error != "a wildcard cannot go through the tunnel" || got[1].Kind == sdk.EdgeKindRefused {
		t.Fatalf("%+v", got)
	}
}

func TestAHostThatLeftLosesOnlyItsOwnRecord(t *testing.T) {
	e := offEnv(t)
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "hand.example.com", Content: serverAddr})
	// another connection of the same server, same zone
	e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "theirs.example.com", Content: serverAddr,
		Comment: "ulvo:" + testServerID + ":other-conn:" + serverAddr})
	e.convergeAt(serverAddr, "a.example.com", "b.example.com")
	e.convergeAt("203.0.113.77", "a.example.com") // b leaves, and the address changed since b was written
	if _, ok := e.recordOf("example.com", "b.example.com", "A"); ok {
		t.Fatal("the record of the host that left is still there")
	}
	for _, n := range []string{"a.example.com", "hand.example.com", "theirs.example.com"} {
		if _, ok := e.recordOf("example.com", n, "A"); !ok {
			t.Fatalf("%s was deleted", n)
		}
	}
}

func TestOutsideAndInvalidHosts(t *testing.T) {
	e := offEnv(t)
	got := e.convergeAt(serverAddr, "x.nozone.net", "bad_host!.example.com")
	wantAnswer(t, got, 0, sdk.EdgeKindOutside, "")
	wantAnswer(t, got, 1, sdk.EdgeKindRefused, "")
	if len(e.fake.Records("example.com")) != 0 {
		t.Fatal("a record was made")
	}
	got = e.convergeAt("not-an-address", "app.example.com")
	if got[0].Kind != sdk.EdgeKindOutside || !strings.Contains(got[0].Detail, "no address") {
		t.Fatalf("%+v", got)
	}
}

func TestZoneModeIsReadAndNeverSet(t *testing.T) {
	e := offEnv(t, "example.com", "other.org", "third.net")
	e.fake.SetSSLMode("example.com", "flexible")
	e.fake.SetSSLMode("other.org", "off")
	e.convergeAt(serverAddr, "a.example.com", "b.other.org", "c.third.net")
	got := e.convergeAt(serverAddr, "a.example.com", "b.other.org", "c.third.net")
	for i := range got {
		wantAnswer(t, got, i, sdk.EdgeKindProxied, "")
	}
	if got[0].Error != "the zone's SSL/TLS mode is Flexible: visitors get a redirect loop; set it to Full (strict) in Cloudflare" {
		t.Fatalf("flexible: %q", got[0].Error)
	}
	if got[1].Error != "the zone's SSL/TLS mode is Off: visitors cannot use HTTPS; set it to Full (strict) in Cloudflare" || got[2].Error != "" {
		t.Fatalf("%+v", got)
	}
	for _, c := range e.fake.Calls() {
		if c.Method != "GET" && strings.Contains(c.Path, "settings") {
			t.Fatalf("the plugin wrote a setting: %+v", c)
		}
	}
}

func TestZoneModeFaults(t *testing.T) {
	for name, off := range map[string]func(e *env){
		"9109": func(e *env) { e.fake.SetFail9109(true) },
		"403":  func(e *env) { e.fake.Deny(fakecf.PermSettings, true) },
	} {
		t.Run(name, func(t *testing.T) {
			e := offEnv(t)
			off(e)
			e.convergeAt(serverAddr, "app.example.com")
			got := e.convergeAt(serverAddr, "app.example.com")
			wantAnswer(t, got, 0, sdk.EdgeKindProxied, "the token lacks Zone Settings, Read: the zone's SSL/TLS mode is not checked")
			if got[0].Error != "" {
				t.Fatalf("error set: %+v", got[0])
			}
		})
	}
}

func TestACommentThatCannotFitIsShortenedByAFixedRule(t *testing.T) {
	long := strings.Repeat("x", 80)
	short := commentScope(long)
	if len(short) > maxScopeText || short == long || short != commentScope(long) || short == commentScope(long[:79]+"y") {
		t.Fatalf("%q", short)
	}
	if commentScope("abc") != "abc" {
		t.Fatal("a short id changed")
	}
	e := newEnv(t, envOpts{tunnel: "off"})
	e.fake.AddZone("example.com", "acct1")
	e.hello(map[string]any{"tunnel": "off"}, "")
	cfg := sdk.NewConfig(map[string]any{
		"settings": map[string]any{"tunnel": "off"}, "server_id": testServerID, "connection": "project/shop",
		"connection_id": long, "edge_target": edgeTarget,
	}, "secrets")
	if err := e.p.configChanged(context.Background(), cfg, 3); err != nil {
		t.Fatal(err)
	}
	e.convergeAt("255.255.255.255", "app.example.com")
	r, _ := e.recordOf("example.com", "app.example.com", "A")
	if len(r.Comment) == 0 || len(r.Comment) > 100 || !strings.HasPrefix(r.Comment, "ulvo:"+testServerID+":"+short+":") {
		t.Fatalf("%d: %q", len(r.Comment), r.Comment)
	}
}

func TestConvergeAtRestMakesOneListAndOneSettingsReadPerZone(t *testing.T) {
	e := offEnv(t, "example.com", "other.org")
	var hosts []string
	for i := 0; i < 5; i++ {
		hosts = append(hosts, fmt.Sprintf("a%d.example.com", i), fmt.Sprintf("b%d.other.org", i))
	}
	e.convergeAt(serverAddr, hosts...)
	got := e.convergeAt(serverAddr, hosts...)
	for i := range got {
		wantAnswer(t, got, i, sdk.EdgeKindProxied, "")
	}
	e.fake.ResetCalls()
	got = e.convergeAt(serverAddr, hosts...)
	n := e.fake.CallCount()
	t.Logf("calls of a converge at rest, 10 hosts in 2 zones: %d", n)
	var lists, settings int
	for _, c := range e.fake.Calls() {
		switch {
		case strings.HasSuffix(c.Path, "/dns_records"):
			lists++
		case strings.HasSuffix(c.Path, "/settings/ssl"):
			settings++
		}
	}
	if n != 4 || lists != 2 || settings != 2 || e.writes() != 0 {
		t.Fatalf("calls: %d (lists %d, settings %d, writes %d): %+v", n, lists, settings, e.writes(), e.fake.Calls())
	}
}

// --- dns/present, dns/cleanup ---

func chal(host, seed string) sdk.DNSChallenge {
	v := fmt.Sprintf("%-43s", seed)
	v = strings.ReplaceAll(v, " ", "_")
	return sdk.DNSChallenge{Host: host, FQDN: sdk.ChallengePrefix + strings.TrimPrefix(host, "*."), Value: v}
}

func TestPresentAndCleanupWithTwoValuesOfOneName(t *testing.T) {
	e := offEnv(t)
	ctx := context.Background()
	c1, c2 := chal("app.example.com", "one"), chal("app.example.com", "two")
	for _, c := range []sdk.DNSChallenge{c1, c2, c1} {
		if err := e.core.DNSPresent(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	txt := func() []fakecf.Record {
		var out []fakecf.Record
		for _, r := range e.fake.Records("example.com") {
			if r.Type == "TXT" {
				out = append(out, r)
			}
		}
		return out
	}
	got := txt()
	if len(got) != 2 || got[0].Comment != ourMark || got[0].TTL != 60 || got[0].Name != c1.FQDN {
		t.Fatalf("%+v", got)
	}
	// somebody's own TXT with a third value, same name: never deleted
	hand := e.fake.AddRecord("example.com", fakecf.Record{Type: "TXT", Name: c1.FQDN, Content: chal("x", "hand").Value})
	// a record with our value but another comment is not ours either
	if err := e.core.DNSCleanup(ctx, c1); err != nil {
		t.Fatal(err)
	}
	got = txt()
	if len(got) != 2 {
		t.Fatalf("after the cleanup of the first value: %+v", got)
	}
	for _, r := range got {
		if r.Content == c1.Value {
			t.Fatal("the first value is still there")
		}
	}
	if err := e.core.DNSCleanup(ctx, c1); err != nil { // already gone
		t.Fatal(err)
	}
	if err := e.core.DNSCleanup(ctx, chal("hand.example.com", "hand")); err != nil {
		t.Fatal(err)
	}
	if err := e.core.DNSCleanup(ctx, c2); err != nil {
		t.Fatal(err)
	}
	got = txt()
	if len(got) != 1 || got[0].ID != hand.ID {
		t.Fatalf("what is left: %+v", got)
	}
}

func TestPresentOnlyAsksAfterTheRecordExistsAndFailsWhenNotVisible(t *testing.T) {
	e := offEnv(t)
	c := chal("app.example.com", "late")
	e.mu.Lock()
	e.seenAfter = 4 // the value shows from the fourth look
	e.mu.Unlock()
	if err := e.core.DNSPresent(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if e.lookups != 4 || len(e.sleeps) != 3 || e.sleeps[0] != 2*time.Second {
		t.Fatalf("lookups %d, sleeps %v", e.lookups, e.sleeps)
	}
	// never visible: every 2 s for 90 s, then 5 s more, then the error
	e2 := offEnv(t)
	e2.hidden = true
	err := e2.core.DNSPresent(context.Background(), chal("app.example.com", "never"))
	if !sdk.IsCode(err, sdk.CodeFailed) || !strings.Contains(err.Error(), "not visible yet") {
		t.Fatalf("%v", err)
	}
	if len(e2.sleeps) != 46 || e2.sleeps[45] != 5*time.Second || e2.lookups != 47 {
		t.Fatalf("sleeps %d, lookups %d", len(e2.sleeps), e2.lookups)
	}
	if _, ok := e2.recordOf("example.com", "_acme-challenge.app.example.com", "TXT"); !ok {
		t.Fatal("no record")
	}
}

func TestPresentRefusesNamesItWasNotAskedFor(t *testing.T) {
	e := offEnv(t)
	ctx := context.Background()
	err := e.core.DNSPresent(ctx, chal("app.nozone.net", "x"))
	if !sdk.IsCode(err, sdk.CodeNotApplicable) {
		t.Fatalf("%v", err)
	}
	bad := chal("app.example.com", "x")
	bad.FQDN = sdk.ChallengePrefix + "other.example.com" // not the challenge name of the host
	if err := e.core.DNSPresent(ctx, bad); !sdk.IsCode(err, sdk.CodeInvalid) {
		t.Fatalf("%v", err)
	}
	if len(e.fake.Records("example.com")) != 0 {
		t.Fatal("a record was made")
	}
	// a wildcard challenge is for the base name
	w := chal("*.app.example.com", "w")
	if err := e.core.DNSPresent(ctx, w); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.recordOf("example.com", "_acme-challenge.app.example.com", "TXT"); !ok {
		t.Fatal("no record for the wildcard")
	}
}

// --- certificates/sign ---

func csrFor(t *testing.T, host string) (string, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), &key.PublicKey
}

func TestSignAsksTheOriginCAAndAMissingPermissionIsNamed(t *testing.T) {
	e := offEnv(t)
	ctx := context.Background()
	csr, pub := csrFor(t, "app.example.com")
	res, err := e.core.Sign(ctx, sdk.SignRequest{Host: "app.example.com", CSRPEM: csr})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(res.ChainPEM))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "app.example.com" || !cert.PublicKey.(*ecdsa.PublicKey).Equal(pub) {
		t.Fatalf("%v %+v", err, cert)
	}
	if iss := e.fake.Issued(); len(iss) != 1 || iss[0].Validity != 90 {
		t.Fatalf("%+v", iss)
	}
	for _, c := range e.fake.Calls() {
		if c.Path == "/client/v4/certificates" && !strings.Contains(c.Body, `"request_type":"origin-ecc"`) {
			t.Fatalf("the request: %s", c.Body)
		}
	}
	// a host of no zone of the token
	csr2, _ := csrFor(t, "app.nozone.net")
	if _, err := e.core.Sign(ctx, sdk.SignRequest{Host: "app.nozone.net", CSRPEM: csr2}); !sdk.IsCode(err, sdk.CodeNotApplicable) {
		t.Fatalf("%v", err)
	}
	// the 403
	e.fake.Deny(fakecf.PermSSL, true)
	_, err = e.core.Sign(ctx, sdk.SignRequest{Host: "app.example.com", CSRPEM: csr})
	if !sdk.IsCode(err, sdk.CodeFailed) || !strings.Contains(err.Error(), "the token lacks SSL and Certificates, Edit") {
		t.Fatalf("%v", err)
	}
	lines, _, _ := e.action("status")
	if !strings.Contains(strings.Join(lines, "\n"), "permission missing: SSL and Certificates, Edit") {
		t.Fatalf("status: %v", lines)
	}
}

// --- status and disconnect ---

func TestStatusSaysKindRecordZoneModeAndMissingPermissions(t *testing.T) {
	e := offEnv(t)
	e.fake.SetSSLMode("example.com", "flexible")
	e.convergeAt(serverAddr, "app.example.com")
	e.convergeAt(serverAddr, "app.example.com", "x.nozone.net")
	lines, _, err := e.action("status")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{"host app.example.com: proxied (record made by Ulvo), fault: the zone's SSL/TLS mode is Flexible",
		"host x.nozone.net: outside", "zone example.com: SSL/TLS mode flexible", "address: " + serverAddr} {
		if !strings.Contains(all, want) {
			t.Fatalf("status lacks %q:\n%s", want, all)
		}
	}
	e.fake.SetFail9109(true)
	lines, _, _ = e.action("status")
	if all = strings.Join(lines, "\n"); !strings.Contains(all, "permission missing: Zone Settings, Read") {
		t.Fatalf("status:\n%s", all)
	}
}

func TestDisconnectRemovesOurARecordsAndTXTAndLeavesTheHandMadeOne(t *testing.T) {
	for _, tunnel := range []string{"off", "on"} {
		t.Run("tunnel "+tunnel, func(t *testing.T) {
			e := newEnv(t, envOpts{tunnel: tunnel})
			e.fake.AddZone("example.com", "acct1")
			e.fake.AddZone("other.org", "acct1")
			if _, _, err := e.action("connect"); err != nil {
				t.Fatal(err)
			}
			hand := e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "hand.example.com", Content: serverAddr})
			handTXT := e.fake.AddRecord("example.com", fakecf.Record{Type: "TXT", Name: "_acme-challenge.hand.example.com", Content: "x"})
			theirs := e.fake.AddRecord("other.org", fakecf.Record{Type: "A", Name: "theirs.other.org", Content: serverAddr,
				Comment: "ulvo:" + testServerID + ":" + connectionID + "2:" + serverAddr}) // a longer id that starts with ours
			// the A records and the challenge records are made by the plugin
			if tunnel == "off" {
				e.convergeAt(serverAddr, "a.example.com", "b.other.org")
			} else {
				e.fake.AddRecord("example.com", fakecf.Record{Type: "A", Name: "a.example.com", Content: serverAddr,
					Comment: ourMark + ":" + serverAddr})
				e.fake.AddRecord("other.org", fakecf.Record{Type: "A", Name: "b.other.org", Content: serverAddr,
					Comment: ourMark + ":" + serverAddr})
			}
			if err := e.core.DNSPresent(context.Background(), chal("a.example.com", "t")); err != nil {
				t.Fatal(err)
			}
			lines, _, err := e.action("disconnect")
			if err != nil {
				t.Fatalf("%v %v", err, lines)
			}
			if !strings.Contains(strings.Join(lines, "\n"), "stays: every record that does not carry the mark "+ourMark) {
				t.Fatalf("it does not say what stays: %v", lines)
			}
			var left []string
			for _, z := range []string{"example.com", "other.org"} {
				for _, r := range e.fake.Records(z) {
					left = append(left, r.ID)
				}
			}
			if len(left) != 3 || !has(left, hand.ID) || !has(left, handTXT.ID) || !has(left, theirs.ID) {
				t.Fatalf("what is left: %v", e.fake.Records("example.com"))
			}
		})
	}
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestPresentWaitIsBoundedByTimeEvenWithASlowResolver(t *testing.T) {
	e := offEnv(t)
	e.p.opts.dnsLimit = 50 * time.Millisecond
	e.p.opts.lookupTXT = func(ctx context.Context, _ string) ([]string, error) {
		<-ctx.Done() // a resolver that answers only when it is cut off
		return nil, ctx.Err()
	}
	start := time.Now()
	err := e.core.DNSPresent(context.Background(), chal("app.example.com", "slow"))
	if !sdk.IsCode(err, sdk.CodeFailed) || !strings.Contains(err.Error(), "not visible yet") {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}
