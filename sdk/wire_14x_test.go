package sdk_test

import (
	"context"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The fields of rounds 14e to 14h have the names the core's providerwire uses
// (the core's wire_14x_test.go holds the same strings).
func TestWire14xNames(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{sdk.EdgeHost{Host: "h", Project: "p", Environment: "e", Login: &sdk.LoginWant{Name: "p.e.web", Entries: []string{"@a.org"}}},
			`{"host":"h","project":"p","environment":"e","login":{"name":"p.e.web","entries":["@a.org"]}}`},
		{sdk.EdgeAnswer{Host: "h", Kind: "edge", Login: sdk.LoginOn, LoginHash: "ab"},
			`{"host":"h","kind":"edge","login":"on","login_hash":"ab"}`},
		{sdk.EdgeRequest{ServerID: "s", Hosts: []sdk.EdgeHost{}, Rules: []sdk.EdgeRule{{ID: "r1", Project: "p", Hosts: []string{"h"}, Path: "/x", Exact: true, Allow: []string{"10.0.0.0/8"}}}},
			`{"server_id":"s","hosts":[],"rules":[{"id":"r1","project":"p","hosts":["h"],"path":"/x","exact":true,"allow":["10.0.0.0/8"]}]}`},
		{sdk.EdgeResponse{Hosts: []sdk.EdgeAnswer{}, Rules: []sdk.EdgeRuleAnswer{{ID: "r1", State: sdk.RuleRefused, Error: "rule is full"}}},
			`{"hosts":[],"rules":[{"id":"r1","state":"refused","error":"rule is full"}]}`},
		{sdk.PurgeRequest{ServerID: "s", Hosts: []string{"h"}}, `{"server_id":"s","hosts":["h"]}`},
		{sdk.PurgeResponse{Hosts: []sdk.PurgeAnswer{{Host: "h", State: sdk.PurgeFailed, Error: "x"}}}, `{"hosts":[{"host":"h","state":"failed","error":"x"}]}`},
		{sdk.StorageRequest{ServerID: "s", Bucket: "b"}, `{"server_id":"s","bucket":"b"}`},
		{sdk.StorageAnswer{Bucket: "b", AccessKey: "k"}, `{"bucket":"b","access_key":"k"}`},
		{sdk.EdgeHost{Host: "h", Project: "p", Environment: "e"}, `{"host":"h","project":"p","environment":"e"}`},
	} {
		if got := string(mustJSON(t, c.v)); got != c.want {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
	}
	if sdk.HookCachePurge != "/hook/v0/cache/purge" || sdk.HookStorageEnsure != "/hook/v0/storage/ensure" {
		t.Error("hook paths")
	}
	if sdk.ExtLogin != "login" || sdk.ExtEdgeRules != "edge-rules" || sdk.ExtCache != "cache" || sdk.ExtStorage != "storage" {
		t.Error("point names")
	}
}

// The test vector of LoginHashOf; the core's providerwire has the same one.
func TestLoginHashOf(t *testing.T) {
	const want = "298dec54f8bbd02acc991aed1b6a01ac2e95af0d9f8d31bf9bd3f060ad63b975"
	if got := sdk.LoginHashOf("app.prod.web", []string{"me@example.com", "@example.org"}); got != want {
		t.Fatalf("got %s", got)
	}
	in := []string{"me@example.com", "@example.org"}
	sdk.LoginHashOf("x", in)
	if in[0] != "me@example.com" {
		t.Fatal("LoginHashOf sorted its argument")
	}
}

type fakeCache struct{}

func (fakeCache) Purge(context.Context, sdk.PurgeRequest) (sdk.PurgeResponse, error) {
	return sdk.PurgeResponse{}, nil
}

type fakeStorage struct{}

func (fakeStorage) EnsureStorage(context.Context, sdk.StorageRequest) (sdk.StorageAnswer, error) {
	return sdk.StorageAnswer{}, nil
}

// A point is listed only with its provider, and the reverse.
func TestValidate14xPoints(t *testing.T) {
	base := sdk.Plugin{Name: "cf", Version: "0.1.0"}
	for name, c := range map[string]struct {
		p  sdk.Plugin
		ok bool
	}{
		"login without edge": {func() sdk.Plugin { p := base; p.ExtensionPoints = []string{sdk.ExtLogin}; return p }(), false},
		"rules without edge": {func() sdk.Plugin { p := base; p.ExtensionPoints = []string{sdk.ExtEdgeRules}; return p }(), false},
		"cache unlisted":     {func() sdk.Plugin { p := base; p.ExtensionPoints = []string{}; p.Cache = fakeCache{}; return p }(), false},
		"cache":              {func() sdk.Plugin { p := base; p.ExtensionPoints = []string{sdk.ExtCache}; p.Cache = fakeCache{}; return p }(), true},
		"storage":            {func() sdk.Plugin { p := base; p.Storage = fakeStorage{}; return p }(), true},
		"storage no code":    {func() sdk.Plugin { p := base; p.ExtensionPoints = []string{sdk.ExtStorage}; return p }(), false},
	} {
		if err := sdk.ValidateForTest(c.p); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
