package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

func ruleTable(routes ...sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		DaemonBackend: "127.0.0.1:9000",
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts:  []sdk.ProxyHost{{Host: "a.test", TLS: "off", Guarded: true}},
		Routes: routes,
	}
}

func confText(t *testing.T, tb sdk.ProxyTable) string {
	t.Helper()
	c, err := confFor("/d", "/m.so", []listenSpec{{Addr: netip.MustParseAddrPort("0.0.0.0:80")}, {Addr: netip.MustParseAddrPort("0.0.0.0:443"), TLS: true}}, tb)
	if err != nil {
		t.Fatal(err)
	}
	return c.text()
}

// A rule change must never change the configuration text: that is why it needs no reload.
func TestConfigurationTextIgnoresRules(t *testing.T) {
	plain := ruleTable(sdk.ProxyRoute{ID: "r1", Host: "a.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}})
	ruled := ruleTable(
		sdk.ProxyRoute{ID: "r1", Host: "a.test", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}},
			Allow: []string{"10.0.0.0/8"}, Rewrite: "/", ResponseHeaders: &sdk.ProxyHeaders{Set: [][2]string{{"X-A", "b"}}}},
		sdk.ProxyRoute{ID: "r2", Host: "a.test", Path: "/x", Exact: true, Answer: &sdk.ProxyAnswer{Status: 410}})
	if confText(t, plain) != confText(t, ruled) {
		t.Fatal("the configuration text depends on the rules")
	}
}

func TestWantedRecordsOfRules(t *testing.T) {
	tb := ruleTable(
		sdk.ProxyRoute{ID: "e", Host: "A.test", Path: "/x/", Exact: true, Answer: &sdk.ProxyAnswer{Status: 301, Location: "/y", KeepPath: true},
			NoDefaultHeaders: []string{"X-Frame-Options", "Permissions-Policy"}},
		sdk.ProxyRoute{ID: "p", Host: "a.test", Path: "/x", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}},
			Allow: []string{"10.1.0.0/16", "fd00::/8"}, Deny: []string{"10.1.2.3/32"}})
	w, _, refused, err := wanted(tb)
	if err != nil || len(refused) != 0 {
		t.Fatalf("err %v refused %v", err, refused)
	}
	if _, ok := w["routes"]["a.test =/x"]; !ok {
		t.Fatalf("no exact key: %v", w["routes"])
	}
	var e, p routeRec
	json.Unmarshal([]byte(w["routes"]["a.test =/x"]), &e)
	json.Unmarshal([]byte(w["routes"]["a.test /x"]), &p)
	if e.AN == nil || e.AN.S != 301 || !e.AN.K || e.ND != 1<<1|1<<4 {
		t.Errorf("exact record %+v", e)
	}
	if !slices.Equal(p.AL[0], []int{10, 1, 0, 0, 16}) || len(p.AL[1]) != 17 || !slices.Equal(p.DN[0], []int{10, 1, 2, 3, 32}) {
		t.Errorf("address record %+v", p)
	}
	var h hostRec
	json.Unmarshal([]byte(w["hosts"]["a.test"]), &h)
	if !h.G || !h.X {
		t.Errorf("host flags %+v", h)
	}
}

func TestWantedClosesARouteWithAnUnholdableRule(t *testing.T) {
	big := strings.Repeat("a", maxRecordBytes)
	tb := ruleTable(
		sdk.ProxyRoute{ID: "bad", Host: "a.test", Path: "/b", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}, Rewrite: "/" + big, Answer: &sdk.ProxyAnswer{Status: 200}},
		sdk.ProxyRoute{ID: "ok", Host: "a.test", Path: "/o", Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}})
	w, _, refused, err := wanted(tb)
	if err != nil || len(refused) != 1 || refused[0].ID != "bad" {
		t.Fatalf("err %v refused %v", err, refused)
	}
	var r routeRec
	json.Unmarshal([]byte(w["routes"]["a.test /b"]), &r)
	if len(r.B) != 0 || r.AN != nil || r.W != "" {
		t.Errorf("the refused route is not closed: %+v", r)
	}
	if !strings.Contains(w["routes"]["a.test /o"], "127.0.0.1:1") {
		t.Error("the other route changed")
	}
}

func TestFeaturesEqualTheManifest(t *testing.T) {
	b, err := os.ReadFile("../../podos-plugin.toml")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "features") {
			line = l
		}
	}
	var got []string
	for _, f := range strings.Split(line[strings.Index(line, "[")+1:strings.LastIndex(line, "]")], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(f), `"`))
	}
	a, c := slices.Clone(got), slices.Clone(features)
	slices.Sort(a)
	slices.Sort(c)
	if !slices.Equal(a, c) {
		t.Fatalf("manifest %v, plugin %v", got, features)
	}
}

// rule_routes is what the core compares with the routes it sent with rule
// fields (minus the refused): a route nginx holds back without any rule field
// is no rule route and must not be taken off the count.
func TestRuleRoutesCountOnlyLoadedRuleRoutes(t *testing.T) {
	one := []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}
	var many []sdk.ProxyBackend // a record over maxRecordBytes, without a rule field
	for i := 0; len(many) < 3000; i++ {
		many = append(many, sdk.ProxyBackend{Addr: "127.0.0.1:" + strconv.Itoa(10000+i)})
	}
	tb := ruleTable(
		sdk.ProxyRoute{ID: "rw", Host: "a.test", Path: "/rw", Backends: one, Rewrite: "/x"},
		sdk.ProxyRoute{ID: "ex", Host: "a.test", Path: "/ex", Exact: true, Backends: one},
		sdk.ProxyRoute{ID: "plain", Host: "a.test", Path: "/p", Backends: one},
		sdk.ProxyRoute{ID: "refused", Host: "a.test", Path: "/r", Backends: one, Rewrite: "no-slash"},
		sdk.ProxyRoute{ID: "refused-exact", Host: "a.test", Path: "/re", Exact: true, Backends: one, Rewrite: "no-slash"},
		sdk.ProxyRoute{ID: "huge", Host: "a.test", Path: "/h", Backends: many},
	)
	split, err := adapter.SplitRules(tb)
	if err != nil {
		t.Fatal(err)
	}
	_, _, held, err := wanted(split.Table)
	if err != nil {
		t.Fatal(err)
	}
	if len(split.Refused) != 2 || len(held) != 1 || held[0].ID != "huge" || held[0].Field == "" {
		t.Fatalf("refused %v held %v", split.Refused, held)
	}
	if got := loadedRuleRoutes(split, held); got != 2 {
		t.Errorf("rule_routes %d, want 2 (rw and ex)", got)
	}
	// a held route that did carry a rule field is taken off
	held = append(held, sdk.ProxyRefusedRoute{ID: "rw", Field: "rule", Reason: "x"})
	if got := loadedRuleRoutes(split, held); got != 1 {
		t.Errorf("rule_routes %d, want 1", got)
	}
}
