package sdk_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// The 15f-2 fields are all omitempty: a table that uses none of them has the
// bytes it had in 15f-1.
func TestRound15f2FieldsAreOmittedWhenEmpty(t *testing.T) {
	b, _ := json.Marshal(sdk.ProxyRoute{ID: "r-1"})
	for _, k := range []string{`"auth"`, `"rate"`, `"max_requests"`, `"cookies"`, `"request_headers"`} {
		if strings.Contains(string(b), k) {
			t.Errorf("an empty route holds %s: %s", k, b)
		}
	}
	b, _ = json.Marshal(sdk.ProxyHost{Host: "a.example", TLS: "on"})
	if strings.Contains(string(b), "strip_basic") {
		t.Errorf("an empty host holds strip_basic: %s", b)
	}
	b, _ = json.Marshal(sdk.ProxyTable{})
	if strings.Contains(string(b), `"auth"`) {
		t.Errorf("an empty table holds auth: %s", b)
	}
	b, _ = json.Marshal(sdk.ProxyStatus{})
	for _, k := range []string{"reloads_last_hour", "zones_full", "evictions", "cookie_lines_removed", "cookie_filter_failed", "script_failures"} {
		if strings.Contains(string(b), k) {
			t.Errorf("an empty status holds %s: %s", k, b)
		}
	}
}

func TestRound15f2WireRoundTrip(t *testing.T) {
	in := sdk.ProxyTable{
		Auth: []sdk.ProxyAuthRecord{{ID: "a-0123456789abcdef", Realm: "Private", Key: strings.Repeat("0", 64),
			Users: []sdk.ProxyAuthUser{{Name: "alice", Hash: strings.Repeat("a", 64)}}}},
		Hosts: []sdk.ProxyHost{{Host: "a.example", TLS: "on", StripBasic: true}},
		Routes: []sdk.ProxyRoute{{
			ID: "r-1", Auth: "a-0123456789abcdef",
			Rate:           &sdk.ProxyRate{ID: "r-1", Requests: 600, PerSeconds: 60},
			MaxRequests:    &sdk.ProxyInFlight{ID: "r-1", Requests: 4},
			Cookies:        &sdk.ProxyCookies{Secure: true, HTTPOnly: true, SameSite: "lax"},
			RequestHeaders: &sdk.ProxyReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", "/p"}}, Remove: []string{"Cookie"}},
		}},
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"auth":[{"id":"a-0123456789abcdef","realm":"Private","key":"`, `"strip_basic":true`,
		`"rate":{"id":"r-1","requests":600,"per_seconds":60}`, `"max_requests":{"id":"r-1","requests":4}`,
		`"cookies":{"secure":true,"http_only":true,"same_site":"lax"}`, `"request_headers":{"set":[["X-Forwarded-Prefix","/p"]],"remove":["Cookie"]}`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("the table lacks %s: %s", k, b)
		}
	}
	var out sdk.ProxyTable
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	back, _ := json.Marshal(out)
	if string(back) != string(b) {
		t.Errorf("round trip changed the table:\n%s\n%s", b, back)
	}
	sb, _ := json.Marshal(sdk.ProxyStatus{ReloadsLastHour: 7, ZonesFull: []string{"busy"}, Evictions: 3, CookieLinesRemoved: 1, CookieFilterFailed: 2, ScriptFailures: 4})
	for _, k := range []string{`"reloads_last_hour":7`, `"zones_full":["busy"]`, `"evictions":3`, `"cookie_lines_removed":1`, `"cookie_filter_failed":2`, `"script_failures":4`} {
		if !strings.Contains(string(sb), k) {
			t.Errorf("status lacks %s: %s", k, sb)
		}
	}
}

func TestRound15f2ReasonsAndFeatures(t *testing.T) {
	for _, r := range []string{sdk.ReasonPassword, sdk.ReasonRate, sdk.ReasonBusy} {
		if !slices.Contains(sdk.Reasons[:], r) {
			t.Errorf("%s is not in Reasons", r)
		}
	}
	if sdk.ReasonPassword != "password" || sdk.ReasonRate != "rate" || sdk.ReasonBusy != "busy" {
		t.Error("the reason values changed")
	}
	want := []string{"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout"}
	got := []string{sdk.FeaturePassword, sdk.FeatureRate, sdk.FeatureMaxRequests, sdk.FeatureCookies, sdk.FeatureRequestHeaders, sdk.FeatureLongTimeout}
	if !slices.Equal(got, want) {
		t.Errorf("features %v, want %v", got, want)
	}
	if sdk.ProxyRefusedAuthNotWritten != "auth record not written" || len(sdk.ProxyRefusedAuthNotWritten) > sdk.MaxRefusedReason {
		t.Errorf("ProxyRefusedAuthNotWritten = %q", sdk.ProxyRefusedAuthNotWritten)
	}
}
