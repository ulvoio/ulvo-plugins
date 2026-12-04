package sdk_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

func TestProtocolIsZeroDotFour(t *testing.T) {
	if sdk.ProtocolVersion != "0.4" {
		t.Fatal(sdk.ProtocolVersion)
	}
}

// The edge fields of wire 0.4 have the names the core's wire package uses.
func TestEdgeWireNames(t *testing.T) {
	b := mustJSON(t, sdk.ProxyTable{Edge: &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip"}, Hosts: []sdk.ProxyHost{{Host: "a.example.com", EdgePeer: "10.1.0.2"}}})
	for _, want := range []string{`"edge":{"visitor_header":"cf-connecting-ip"}`, `"edge_peer":"10.1.0.2"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %s in %s", want, b)
		}
	}
	b = mustJSON(t, sdk.ProxyTable{})
	if strings.Contains(string(b), `"edge"`) {
		t.Fatalf("edge must be absent without the listener: %s", b)
	}
	b = mustJSON(t, sdk.EdgeRequest{ServerID: "s", Hosts: []sdk.EdgeHost{{Host: "h", Project: "p", Environment: "e"}}})
	if string(b) != `{"server_id":"s","hosts":[{"host":"h","project":"p","environment":"e"}]}` {
		t.Fatal(string(b))
	}
	b = mustJSON(t, sdk.EdgeRequest{ServerID: "s", Hosts: []sdk.EdgeHost{{Host: "h", Project: "p", Environment: "e", Keep: true}}})
	if string(b) != `{"server_id":"s","hosts":[{"host":"h","project":"p","environment":"e","keep":true}]}` {
		t.Fatal(string(b))
	}
	b = mustJSON(t, sdk.ActionLine{Done: true, Set: map[string]string{"tunnel_id": "t"}})
	if string(b) != `{"done":true,"set":{"tunnel_id":"t"}}` {
		t.Fatal(string(b))
	}
}

// The rule fields of a route are the fields of pathrule.Fields under the same
// JSON names.
func TestProxyRouteRuleFieldsArePathruleFields(t *testing.T) {
	f := pathrule.Fields{
		Exact:            true,
		Rewrite:          "/bubu",
		Answer:           &pathrule.Answer{Status: 302, Location: "https://example.com/x", KeepPath: true},
		ResponseHeaders:  &pathrule.WireHeaders{Set: [][2]string{{"X-A", "1"}}, Add: [][2]string{{"X-B", "2"}}, Remove: []string{"Server"}},
		NoDefaultHeaders: []string{"x-a"},
		Allow:            []string{"10.0.0.0/8"},
		AllowSet:         true,
		Deny:             []string{"10.1.0.0/16"},
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var r sdk.ProxyRoute
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	back, _ := json.Marshal(struct {
		Exact            bool              `json:"exact,omitempty"`
		Rewrite          string            `json:"rewrite,omitempty"`
		Answer           *sdk.ProxyAnswer  `json:"answer,omitempty"`
		ResponseHeaders  *sdk.ProxyHeaders `json:"response_headers,omitempty"`
		NoDefaultHeaders []string          `json:"no_default_headers,omitempty"`
		Allow            []string          `json:"allow,omitempty"`
		AllowSet         bool              `json:"allow_set,omitempty"`
		Deny             []string          `json:"deny,omitempty"`
	}{r.Exact, r.Rewrite, r.Answer, r.ResponseHeaders, r.NoDefaultHeaders, r.Allow, r.AllowSet, r.Deny})
	if string(back) != string(b) {
		t.Errorf("wire route holds\n%s\nthe rule fields were\n%s", back, b)
	}
	var routeNames []string
	rt := reflect.TypeOf(sdk.ProxyRoute{})
	for i := 0; i < rt.NumField(); i++ {
		n, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		routeNames = append(routeNames, n)
	}
	ft := reflect.TypeOf(pathrule.Fields{})
	for i := 0; i < ft.NumField(); i++ {
		n, _, _ := strings.Cut(ft.Field(i).Tag.Get("json"), ",")
		if !slices.Contains(routeNames, n) {
			t.Errorf("ProxyRoute has no field %q", n)
		}
	}
}

func TestProxyAppliedAlwaysCarriesRuleRoutes(t *testing.T) {
	b, _ := json.Marshal(sdk.ProxyApplied{Generation: 3})
	if string(b) != `{"generation":3,"rule_routes":0}` {
		t.Errorf("got %s", b)
	}
	b, _ = json.Marshal(sdk.ProxyApplied{Generation: 4, RuleRoutes: 2, Refused: []sdk.ProxyRefusedRoute{{ID: "r-1", Field: "rewrite", Reason: "x"}}})
	if string(b) != `{"generation":4,"rule_routes":2,"refused":[{"id":"r-1","field":"rewrite","reason":"x"}]}` {
		t.Errorf("got %s", b)
	}
}

func TestNewReasonsAreInTheClosedList(t *testing.T) {
	for _, r := range []string{sdk.ReasonRule, sdk.ReasonAddress} {
		if !slices.Contains(sdk.Reasons[:], r) {
			t.Errorf("%s is not in Reasons", r)
		}
	}
}

func TestHelloCarriesFeatures(t *testing.T) {
	b, _ := json.Marshal(sdk.HelloRequest{Name: "x", Version: "0.1.0", Protocols: []string{"0.3"}, ExtensionPoints: []string{"proxy"}, Features: []string{sdk.FeatureExact, sdk.FeatureGuard}})
	if !strings.Contains(string(b), `"features":["exact","guard"]`) {
		t.Errorf("got %s", b)
	}
	b, _ = json.Marshal(sdk.HelloRequest{Name: "x", Version: "0.1.0", Protocols: []string{"0.1"}, ExtensionPoints: []string{}})
	if strings.Contains(string(b), "features") {
		t.Errorf("a provider's hello carries features: %s", b)
	}
}

func TestRound14cLockWire(t *testing.T) {
	if sdk.FeatureLock != "lock" || sdk.ProxiedLock != "lock" || sdk.ProxiedOpen != "open" || sdk.MaxSources != 64 || sdk.ReasonOriginLock != "origin_lock" {
		t.Errorf("constants changed")
	}
	if !slices.Contains(sdk.Reasons[:], sdk.ReasonOriginLock) {
		t.Errorf("origin_lock is not in Reasons")
	}
	b, _ := json.Marshal(sdk.ProxyTable{Edge: &sdk.ProxyEdge{VisitorHeader: "cf-connecting-ip", Sources: []string{"173.245.48.0/20"}}, Hosts: []sdk.ProxyHost{{Host: "a.test", Proxied: sdk.ProxiedLock}}})
	for _, w := range []string{`"sources":["173.245.48.0/20"]`, `"proxied":"lock"`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("%s lacks %s", b, w)
		}
	}
	if strings.Contains(string(b), `"policy"`) {
		t.Errorf("%s has a policy", b)
	}
	b, _ = json.Marshal(sdk.EdgeResponse{Sources: []string{"2400:cb00::/32"}})
	if !strings.Contains(string(b), `"sources":["2400:cb00::/32"]`) {
		t.Errorf("got %s", b)
	}
	b, _ = json.Marshal(sdk.EdgeResponse{})
	if strings.Contains(string(b), "sources") {
		t.Errorf("got %s", b)
	}
}
