package adapter

import (
	"fmt"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

func testRecord(id string) sdk.ProxyAuthRecord {
	return sdk.ProxyAuthRecord{ID: id, Realm: "Private", Key: strings.Repeat("ab", 32), Users: []sdk.ProxyAuthUser{}}
}

func authRoute(id, rec string) sdk.ProxyRoute {
	return sdk.ProxyRoute{ID: id, Host: "a.test", Path: "/", Auth: rec, Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}}
}

func TestSplitRulesAuth(t *testing.T) {
	in := sdk.ProxyTable{
		Auth:   []sdk.ProxyAuthRecord{testRecord("a-0000000000000001"), {ID: "a-0000000000000003", Realm: "x", Key: "no"}},
		Routes: []sdk.ProxyRoute{authRoute("r-ok", "a-0000000000000001"), authRoute("r-bad", "a-0000000000000003"), authRoute("r-none", "a-ffffffffffffffff")},
	}
	got, err := SplitRulesWith(in, pathrule.Features)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Table.Auth) != 1 || got.Table.Auth[0].ID != "a-0000000000000001" {
		t.Errorf("auth list %+v: want the good record only", got.Table.Auth)
	}
	why := map[string]string{}
	for _, r := range got.Refused {
		why[r.ID] = r.Reason
	}
	if why["a-0000000000000003"] != sdk.ProxyRefusedAuthNotWritten || why["r-bad"] != sdk.ProxyRefusedAuthNotWritten || why["r-none"] != ReasonAuthMissing || len(why) != 3 {
		t.Errorf("refused %v", why)
	}
	if len(got.Table.Routes[0].Backends) != 1 || len(got.Table.Routes[1].Backends) != 0 || len(got.Table.Routes[2].Backends) != 0 {
		t.Errorf("routes not closed as they should: %+v", got.Table.Routes)
	}
	if got.RuleRoutes != 1 {
		t.Errorf("RuleRoutes %d, want 1", got.RuleRoutes)
	}
}

func TestSplitRulesAuthTable(t *testing.T) {
	dup := sdk.ProxyTable{Auth: []sdk.ProxyAuthRecord{testRecord("a-0000000000000001"), testRecord("a-0000000000000001")}}
	if _, err := SplitRulesWith(dup, pathrule.Features); err != ErrDuplicateAuth {
		t.Errorf("two records of one id: %v, want ErrDuplicateAuth", err)
	}
	var many sdk.ProxyTable
	for i := 0; i < 257; i++ {
		many.Auth = append(many.Auth, testRecord(fmt.Sprintf("a-%016x", i)))
	}
	if _, err := SplitRulesWith(many, pathrule.Features); err == nil {
		t.Errorf("257 records are accepted")
	}
}

func TestSplitRulesLongTimeout(t *testing.T) {
	mk := func(id string, mx int) sdk.ProxyRoute {
		r := sdk.ProxyRoute{ID: id, Host: "a.test", Path: "/" + id, ResponseTimeoutSeconds: pathrule.LongTimeout, Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}}
		if mx > 0 {
			r.MaxRequests = &sdk.ProxyInFlight{ID: "r-0000000000000001", Requests: mx}
		}
		return r
	}
	got, _ := SplitRulesWith(sdk.ProxyTable{Routes: []sdk.ProxyRoute{mk("ok", 1), mk("ok100", 100), mk("none", 0), mk("many", 101)}}, pathrule.Features)
	bad := map[string]string{}
	for _, r := range got.Refused {
		bad[r.ID] = r.Field
	}
	if len(bad) != 2 || bad["none"] != "timeout" || bad["many"] != "timeout" {
		t.Errorf("refused %v, want none and many for timeout", bad)
	}
}

func TestRefuseAuth(t *testing.T) {
	in := sdk.ProxyTable{
		Auth:   []sdk.ProxyAuthRecord{testRecord("a-0000000000000001"), testRecord("a-0000000000000002")},
		Routes: []sdk.ProxyRoute{authRoute("r-1", "a-0000000000000001"), authRoute("r-2", "a-0000000000000002")},
	}
	got, _ := SplitRulesWith(in, pathrule.Features)
	got.RefuseAuth("a-0000000000000001")
	got.RefuseAuth() // nothing
	if len(got.Table.Auth) != 1 || got.Table.Auth[0].ID != "a-0000000000000002" {
		t.Errorf("auth list %+v", got.Table.Auth)
	}
	if len(got.Table.Routes[0].Backends) != 0 || got.Table.Routes[0].Backends == nil || len(got.Table.Routes[1].Backends) != 1 {
		t.Errorf("routes %+v", got.Table.Routes)
	}
	if got.RuleRoutes != 1 || len(got.Refused) != 2 {
		t.Errorf("RuleRoutes %d refused %+v", got.RuleRoutes, got.Refused)
	}
	for _, r := range got.Refused {
		if r.Reason != sdk.ProxyRefusedAuthNotWritten {
			t.Errorf("refused %+v", r)
		}
	}
}

func TestReqHeaderPlan(t *testing.T) {
	if len(ReqHeaderSlots) != len(pathrule.RequestHeaderNames) {
		t.Fatalf("%d slots for %d names", len(ReqHeaderSlots), len(pathrule.RequestHeaderNames))
	}
	plan := ReqHeaderPlan(&sdk.ProxyReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", "/p"}, {"Authorization", "x"}}, Remove: []string{"Cookie"}})
	for _, c := range plan {
		switch c.Slot.Name {
		case "X-Forwarded-Prefix":
			if c.Action != ReqSet || c.Value != "/p" {
				t.Errorf("prefix: %+v", c)
			}
		case "Cookie":
			if c.Action != ReqRemove {
				t.Errorf("cookie: %+v", c)
			}
		case "Authorization": // remove-only: a set is ignored here, the check refuses it
			if c.Action != ReqPass {
				t.Errorf("authorization: %+v", c)
			}
		case "X-Forwarded-Port":
			if c.Action != ReqRemove {
				t.Errorf("untrusted name not removed by default: %+v", c)
			}
		case "User-Agent":
			if c.Action != ReqPass {
				t.Errorf("user-agent: %+v", c)
			}
		}
	}
	if s, ok := ReqHeaderSlotFor("x-script-name"); !ok || s.Name != "X-Script-Name" || s.NginxVar != "$rq_"+string(rune('0'+s.Index)) {
		t.Errorf("slot lookup: %+v %v", s, ok)
	}
	if _, ok := ReqHeaderSlotFor("Host"); ok {
		t.Errorf("Host has a slot")
	}
	for _, f := range []func() string{NginxReqHeaderVars, NginxReqHeaderLines, HaproxyReqHeaderLines} {
		if out := f(); out == "" || strings.Contains(out, "\r") {
			t.Errorf("generated text %q", out)
		}
	}
}

func TestStatusCounters(t *testing.T) {
	var c StatusCounters
	if !c.Scan("2026/01/01 [error] podos-js-fail something") || !c.Scan("podos-lua-fail x") || c.Scan("an ordinary line") {
		t.Errorf("Scan did not tell the markers")
	}
	c.Evictions(3)
	c.CookieLinesRemoved(2)
	c.CookieFilterFailed(1)
	c.SetReloadsLastHour(4)
	c.SetZonesFull("busy", "auth")
	var st sdk.ProxyStatus
	c.Fill(&st)
	if st.ScriptFailures != 2 || st.Evictions != 3 || st.CookieLinesRemoved != 2 || st.CookieFilterFailed != 1 || st.ReloadsLastHour != 4 || len(st.ZonesFull) != 2 {
		t.Errorf("status %+v", st)
	}
}

// A line of a 401 for the password reaches the core in every access mode (the
// guessing alarm counts it); no other line does in mode off.
func TestMeterPasswordLineInModeOff(t *testing.T) {
	m := NewMeter(nil, nil)
	m.SetTable(sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1", Host: "a.test", Path: "/", Access: sdk.AccessOff}}})
	if !m.Observe(Prefix{ID: "r-1", Status: 401, Reason: sdk.ReasonPasswordWrong}) {
		t.Errorf("a 401 for the password does not pass in mode off")
	}
	for _, p := range []Prefix{
		{ID: "r-1", Status: 200}, {ID: "r-1", Status: 401, Reason: sdk.ReasonPassword}, {ID: "r-1", Status: 429, Reason: sdk.ReasonPassword},
		{ID: "r-1", Status: 429, Reason: sdk.ReasonRate}, {ID: "r-1", Status: 503, Reason: sdk.ReasonBusy},
	} {
		if m.Observe(p) {
			t.Errorf("%+v passes in mode off", p)
		}
	}
}
