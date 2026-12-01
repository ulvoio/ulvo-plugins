package adapter

import (
	"os"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

func loadVectors(t *testing.T) pathrule.Vectors {
	t.Helper()
	data, err := os.ReadFile("../../sdk/sdktest/testdata/rules15f.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := pathrule.LoadVectors(data)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func routeOf(id string, f pathrule.Fields) sdk.ProxyRoute {
	r := sdk.ProxyRoute{ID: id, Host: "shop.test", Path: "/" + id, Backends: []sdk.ProxyBackend{{Addr: "10.0.0.1:80", Weight: 1}}, ToDaemon: ""}
	r.Exact, r.Rewrite, r.NoDefaultHeaders = f.Exact, f.Rewrite, f.NoDefaultHeaders
	r.Allow, r.AllowSet, r.Deny = f.Allow, f.AllowSet, f.Deny
	if a := f.Answer; a != nil {
		r.Answer = &sdk.ProxyAnswer{Status: a.Status, Location: a.Location, KeepPath: a.KeepPath}
	}
	if h := f.ResponseHeaders; h != nil {
		r.ResponseHeaders = &sdk.ProxyHeaders{Set: h.Set, Add: h.Add, Remove: h.Remove}
	}
	r.Auth = f.Auth
	if x := f.Rate; x != nil {
		r.Rate = &sdk.ProxyRate{ID: x.ID, Requests: x.Requests, PerSeconds: x.PerSeconds}
	}
	if x := f.MaxRequests; x != nil {
		r.MaxRequests = &sdk.ProxyInFlight{ID: x.ID, Requests: x.Requests}
	}
	if x := f.Cookies; x != nil {
		r.Cookies = &sdk.ProxyCookies{Secure: x.Secure, HTTPOnly: x.HTTPOnly, SameSite: x.SameSite}
	}
	if x := f.RequestHeaders; x != nil {
		r.RequestHeaders = &sdk.ProxyReqHeaders{Set: x.Set, Remove: x.Remove}
	}
	return r
}

// Round 15f-2 vectors that name an auth record or a timeout are checked on
// the table (CheckAuth, CheckLongTimeout), which the sdk track builds.
func tableLevel(auth *pathrule.AuthRecord, timeout int) bool { return auth != nil || timeout != 0 }

// A route that names an auth record needs the record in the table.
func namesRecord(f pathrule.Fields) bool { return f.Auth != "" }

// A route with a round 15f-2 field of a feature that is not declared is
// closed, with that field named; with the feature declared it stays open.
func TestSplitRulesClosesUndeclaredFeatures(t *testing.T) {
	cases := map[string]struct {
		fields  pathrule.Fields
		timeout int
		field   string
		feature string
	}{
		"auth":            {pathrule.Fields{Auth: "a-0123456789abcdef"}, 0, "auth", sdk.FeaturePassword},
		"rate":            {pathrule.Fields{Rate: &pathrule.RateLimit{ID: "r-0123456789abcdef", Requests: 5, PerSeconds: 60}}, 0, "rate", sdk.FeatureRate},
		"max_requests":    {pathrule.Fields{MaxRequests: &pathrule.InFlight{ID: "r-0123456789abcdef", Requests: 5}}, 0, "max_requests", sdk.FeatureMaxRequests},
		"cookies":         {pathrule.Fields{Cookies: &pathrule.Cookies{Secure: true}}, 0, "cookies", sdk.FeatureCookies},
		"request_headers": {pathrule.Fields{RequestHeaders: &pathrule.WireReqHeaders{Remove: []string{"Cookie"}}}, 0, "request_headers", sdk.FeatureRequestHeaders},
		"timeout":         {pathrule.Fields{MaxRequests: &pathrule.InFlight{ID: "r-0123456789abcdef", Requests: 5}}, 3600, "max_requests", sdk.FeatureLongTimeout},
	}
	for name, c := range cases {
		r := routeOf("x-"+name, c.fields)
		r.ResponseTimeoutSeconds = c.timeout
		in := sdk.ProxyTable{Routes: []sdk.ProxyRoute{r}}
		if c.fields.Auth != "" {
			in.Auth = []sdk.ProxyAuthRecord{{ID: c.fields.Auth, Realm: "Private", Key: strings.Repeat("00", 32), Users: []sdk.ProxyAuthUser{}}}
		}
		got, err := SplitRules(in)
		if err != nil || len(got.Refused) != 1 || got.Refused[0].Field != c.field || got.Refused[0].Reason != ReasonFeatureNotDeclared {
			t.Errorf("%s: undeclared: %+v %v", name, got.Refused, err)
			continue
		}
		cr := got.Table.Routes[0]
		if len(cr.Backends) != 0 || HasRuleFields(cr) || cr.Backends == nil || got.RuleRoutes != 0 {
			t.Errorf("%s: the route is not closed: %+v", name, cr)
		}
		if got, _ := SplitRulesWith(in, []string{sdk.FeatureExact, "other"}); len(got.Refused) != 1 {
			t.Errorf("%s: another feature opened it", name)
		}
		if got, _ := SplitRulesWith(in, []string{c.feature, sdk.FeatureMaxRequests}); len(got.Refused) != 0 || len(got.Table.Routes[0].Backends) != 1 {
			t.Errorf("%s: declared: %+v", name, got.Refused)
		}
	}
}

// Every accept vector stays open, every refuse vector is closed and named
// with a field the shared check names.
func TestSplitRulesVectors(t *testing.T) {
	v := loadVectors(t)
	var routes []sdk.ProxyRoute
	wantRefuse := map[string]pathrule.RefuseVector{}
	loaded := 0
	for i, a := range v.Accept {
		if tableLevel(a.Auth, a.Timeout) || namesRecord(a.Fields) {
			continue
		}
		r := routeOf("a"+itoa(i), a.Fields)
		routes = append(routes, r)
		if HasRuleFields(r) {
			loaded++
		}
	}
	for i, r := range v.Refuse {
		if tableLevel(r.Auth, r.Timeout) || namesRecord(r.Fields) {
			continue
		}
		id := "x" + itoa(i)
		routes = append(routes, routeOf(id, r.Fields))
		wantRefuse[id] = r
	}
	in := sdk.ProxyTable{Routes: routes}
	got, err := SplitRulesWith(in, pathrule.Features)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Refused) != len(wantRefuse) {
		t.Errorf("refused %d routes, want %d", len(got.Refused), len(wantRefuse))
	}
	for _, r := range got.Refused {
		rv, ok := wantRefuse[r.ID]
		if !ok {
			t.Errorf("route %s was refused but is no refuse vector", r.ID)
			continue
		}
		named := false
		for _, p := range pathrule.CheckFields(rv.Fields) {
			named = named || p.Field == r.Field
		}
		if !named {
			t.Errorf("%s: field %q is not one the check names", rv.Name, r.Field)
		}
		if r.Reason == "" || len(r.Reason) > sdk.MaxRefusedReason {
			t.Errorf("%s: reason of %d bytes", rv.Name, len(r.Reason))
		}
	}
	if got.RuleRoutes != loaded {
		t.Errorf("RuleRoutes %d, want %d", got.RuleRoutes, loaded)
	}
	for i, r := range got.Table.Routes {
		if _, refused := wantRefuse[r.ID]; refused {
			if len(r.Backends) != 0 || r.ToDaemon != "" || HasRuleFields(sdk.ProxyRoute{Rewrite: r.Rewrite, Answer: r.Answer, ResponseHeaders: r.ResponseHeaders, AllowSet: r.AllowSet, Allow: r.Allow, Deny: r.Deny, NoDefaultHeaders: r.NoDefaultHeaders, Auth: r.Auth, Rate: r.Rate, MaxRequests: r.MaxRequests, Cookies: r.Cookies, RequestHeaders: r.RequestHeaders}) {
				t.Errorf("closed route %s still has backends or rule fields: %+v", r.ID, r)
			}
			if r.Exact != in.Routes[i].Exact || r.Path != in.Routes[i].Path || r.Host != in.Routes[i].Host {
				t.Errorf("closed route %s lost its key", r.ID)
			}
			if r.Backends == nil {
				t.Errorf("closed route %s has null backends (the wire has a list)", r.ID)
			}
		} else if len(r.Backends) != 1 {
			t.Errorf("accepted route %s lost its backends", r.ID)
		}
	}
	// the table received is not changed
	if len(in.Routes[len(in.Routes)-1].Backends) != 1 {
		t.Errorf("SplitRules changed its input")
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i < 10 {
		return d[i : i+1]
	}
	return itoa(i/10) + d[i%10:i%10+1]
}

func TestSplitRulesNoRulesIsUntouched(t *testing.T) {
	in := sdk.ProxyTable{Routes: []sdk.ProxyRoute{routeOf("r-1", pathrule.Fields{}), routeOf("r-2", pathrule.Fields{})}}
	got, err := SplitRules(in)
	if err != nil || len(got.Refused) != 0 || got.RuleRoutes != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSplitRulesVisitorAddressHeader(t *testing.T) {
	withRule := routeOf("r-1", pathrule.Fields{Allow: []string{"10.0.0.0/8"}, AllowSet: true})
	plain := routeOf("r-2", pathrule.Fields{})
	for name, c := range map[string]struct {
		route sdk.ProxyRoute
		fails bool
	}{
		"allow":      {withRule, true},
		"deny":       {routeOf("r-3", pathrule.Fields{Deny: []string{"10.0.0.0/8"}}), true},
		"allow_set":  {routeOf("r-4", pathrule.Fields{AllowSet: true}), true},
		"no address": {plain, false},
	} {
		in := sdk.ProxyTable{Routes: []sdk.ProxyRoute{c.route}}
		in.Policy.VisitorAddressHeader = "X-Real-Ip"
		_, err := SplitRules(in)
		if (err != nil) != c.fails {
			t.Errorf("%s: err %v, want failure %v", name, err, c.fails)
		}
	}
}

func TestSplitRulesReasonIsBounded(t *testing.T) {
	var ps []pathrule.Problem
	for i := 0; i < 20; i++ {
		ps = append(ps, pathrule.Problem{Field: "allow", Text: strings.Repeat("é", 30)})
	}
	got := reason(ps)
	if len(got) > sdk.MaxRefusedReason || len(got) < sdk.MaxRefusedReason-3 {
		t.Fatalf("reason of %d bytes", len(got))
	}
	if strings.ToValidUTF8(got, "") != got {
		t.Errorf("the reason was cut inside a character")
	}
}
