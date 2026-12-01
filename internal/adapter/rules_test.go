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
	return r
}

// Every accept vector stays open, every refuse vector is closed and named
// with a field the shared check names.
func TestSplitRulesVectors(t *testing.T) {
	v := loadVectors(t)
	var routes []sdk.ProxyRoute
	wantRefuse := map[string]pathrule.RefuseVector{}
	loaded := 0
	for i, a := range v.Accept {
		r := routeOf("a"+itoa(i), a.Fields)
		routes = append(routes, r)
		if HasRuleFields(r) {
			loaded++
		}
	}
	for i, r := range v.Refuse {
		id := "x" + itoa(i)
		routes = append(routes, routeOf(id, r.Fields))
		wantRefuse[id] = r
	}
	in := sdk.ProxyTable{Routes: routes}
	got, err := SplitRules(in)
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
			if len(r.Backends) != 0 || r.ToDaemon != "" || HasRuleFields(sdk.ProxyRoute{Rewrite: r.Rewrite, Answer: r.Answer, ResponseHeaders: r.ResponseHeaders, AllowSet: r.AllowSet, Allow: r.Allow, Deny: r.Deny, NoDefaultHeaders: r.NoDefaultHeaders}) {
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
