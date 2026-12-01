package pathrule

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func has(ps []Problem, field string) bool {
	return slices.ContainsFunc(ps, func(p Problem) bool { return p.Field == field })
}

func strs(s ...string) *[]string { return &s }

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"1": 1, "32M": 32 << 20, "512k": 512 << 10, "1g": 1 << 30, "16G": 16 << 30, "100": 100} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "M", "0", "0M", "17G", "-1M", "1.5M", "1 M", "1T", "99999999999999999999", "16385M", "1MB"} {
		if got, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) = %d, want an error", in, got)
		}
	}
}

func TestRuleCheckAcceptsGoodRules(t *testing.T) {
	no := false
	good := []Rule{
		{},
		{Match: "exact"},
		{Match: "prefix", Service: "web", Rewrite: "/bubu", MaxBody: "64M", Timeout: 300},
		{Rewrite: "/"},
		{Status: 404},
		{Redirect: &Redirect{To: "/new"}},
		{Redirect: &Redirect{To: "https://example.com/x?y=1", Status: 308, KeepPath: &no}},
		{Allow: strs(), Deny: strs("10.0.0.0/8", "10.0.0.1")},
		{Allow: strs("203.0.113.0/24"), ResponseHeaders: &Headers{Set: map[string]string{"X-A": "1"}, Add: map[string]string{"X-B": "2"}, Remove: []string{"Server"}}},
		{Timeout: 5}, {Timeout: 15}, {Timeout: 60},
	}
	for i, r := range good {
		if ps := r.Check(); len(ps) > 0 {
			t.Errorf("rule %d: %v", i, ps)
		}
	}
}

func TestRuleCheckRefusesEachBadKey(t *testing.T) {
	yes, no := true, false
	manyNames := map[string]string{}
	for i := 0; i < 17; i++ {
		manyNames[fmt.Sprintf("X-N%d", i)] = "v"
	}
	cases := []struct {
		name  string
		r     Rule
		field string
	}{
		{"match", Rule{Match: "regex"}, "match"},
		{"service name", Rule{Service: "Web"}, "service"},
		{"service long", Rule{Service: strings.Repeat("a", 64)}, "service"},
		{"rewrite relative", Rule{Rewrite: "bubu"}, "rewrite"},
		{"rewrite slash", Rule{Rewrite: "/bubu/"}, "rewrite"},
		{"status 200", Rule{Status: 200}, "status"},
		{"status 401", Rule{Status: 401}, "status"},
		{"status 407", Rule{Status: 407}, "status"},
		{"status 600", Rule{Status: 600}, "status"},
		{"status and redirect", Rule{Status: 404, Redirect: &Redirect{To: "/x"}}, "redirect"},
		{"status and rewrite", Rule{Status: 404, Rewrite: "/x"}, "rewrite"},
		{"status and service", Rule{Status: 404, Service: "web"}, "service"},
		{"redirect and rewrite", Rule{Redirect: &Redirect{To: "/x"}, Rewrite: "/x"}, "rewrite"},
		{"redirect empty", Rule{Redirect: &Redirect{}}, "redirect.to"},
		{"redirect userinfo", Rule{Redirect: &Redirect{To: "https://a@example.com/"}}, "redirect.to"},
		{"redirect status", Rule{Redirect: &Redirect{To: "/x", Status: 303}}, "redirect.status"},
		{"redirect query keeps path by default", Rule{Redirect: &Redirect{To: "/x?a=1"}}, "redirect.keep_path"},
		{"redirect query keep true", Rule{Redirect: &Redirect{To: "/x?a=1", KeepPath: &yes}}, "redirect.keep_path"},
		{"header closed", Rule{ResponseHeaders: &Headers{Set: map[string]string{"Set-Cookie": "a=b"}}}, "response_headers.set"},
		{"header podos", Rule{ResponseHeaders: &Headers{Remove: []string{"Podos-X"}}}, "response_headers.remove"},
		{"header twice", Rule{ResponseHeaders: &Headers{Set: map[string]string{"X-A": "1"}, Add: map[string]string{"x-a": "2"}}}, "response_headers.add"},
		{"header value", Rule{ResponseHeaders: &Headers{Add: map[string]string{"X-A": "a\r\nb"}}}, "response_headers.add"},
		{"header count", Rule{ResponseHeaders: &Headers{Set: manyNames}}, "response_headers"},
		{"allow range", Rule{Allow: strs("nope")}, "allow"},
		{"allow 33", Rule{Allow: strs(manyRanges(33)...)}, "allow"},
		{"deny range", Rule{Deny: strs("10.0.0.0/40")}, "deny"},
		{"deny 33", Rule{Deny: strs(manyRanges(33)...)}, "deny"},
		{"max_body", Rule{MaxBody: "17G"}, "max_body"},
		{"max_body zero", Rule{MaxBody: "0"}, "max_body"},
		{"timeout 20", Rule{Timeout: 20}, "timeout"},
		{"timeout 301", Rule{Timeout: 301}, "timeout"},
		{"timeout negative", Rule{Timeout: -5}, "timeout"},
		{"timeout 1", Rule{Timeout: 1}, "timeout"},
		{"too big", Rule{Redirect: &Redirect{To: "/" + strings.Repeat("a", 2047), KeepPath: &no}, ResponseHeaders: &Headers{Set: bigHeaders()}}, ""},
	}
	for _, c := range cases {
		ps := c.r.Check()
		if !has(ps, c.field) {
			t.Errorf("%s: want a problem on %q, got %v", c.name, c.field, ps)
		}
	}
}

func manyRanges(n int) []string {
	var l []string
	for i := 0; i < n; i++ {
		l = append(l, fmt.Sprintf("10.%d.0.0/16", i))
	}
	return l
}

func bigHeaders() map[string]string {
	m := map[string]string{}
	for i := 0; i < 16; i++ {
		m[fmt.Sprintf("X-N%02d", i)] = strings.Repeat("v", 2048)
	}
	return m
}

func TestRuleCheckReturnsEveryProblem(t *testing.T) {
	r := Rule{Match: "x", Status: 200, Timeout: 7, MaxBody: "zz", Allow: strs("bad")}
	ps := r.Check()
	for _, f := range []string{"match", "status", "timeout", "max_body", "allow"} {
		if !has(ps, f) {
			t.Errorf("no problem on %s: %v", f, ps)
		}
	}
}

func TestCheckFieldsEveryProblemAndTheWireSize(t *testing.T) {
	f := Fields{
		Rewrite:         "bad",
		Answer:          &Answer{Status: 200},
		ResponseHeaders: &WireHeaders{Set: [][2]string{{"Set-Cookie", "x"}}},
		Allow:           []string{"10.0.0.1/8"},
		Deny:            []string{"zz"},
	}
	ps := CheckFields(f)
	for _, field := range []string{"rewrite", "status", "response_headers.set", "allow", "deny"} {
		if !has(ps, field) {
			t.Errorf("no problem on %s: %v", field, ps)
		}
	}
	if n := WireBytes(Fields{Exact: true}); n != len(`{"exact":true}`) {
		t.Errorf("WireBytes = %d", n)
	}
	if WireBytes(Fields{}) != 2 {
		t.Error("an empty rule is {}")
	}
	big := Fields{ResponseHeaders: &WireHeaders{}}
	for i := 0; i < 16; i++ {
		big.ResponseHeaders.Set = append(big.ResponseHeaders.Set, [2]string{fmt.Sprintf("X-N%02d", i), strings.Repeat("v", 2048)})
	}
	if WireBytes(big) <= MaxRuleBytes || !has(CheckFields(big), "") {
		t.Error("a rule over 8 KiB was accepted")
	}
}

func TestClosedHeaderIsTheListPlusThePrefix(t *testing.T) {
	for _, n := range ClosedResponseHeaders {
		if n != strings.ToLower(n) || !ClosedHeader(n) || !ClosedHeader(strings.ToUpper(n)) {
			t.Errorf("%s", n)
		}
	}
	for _, n := range []string{"Podos-X", "podos-", "PODOS-Route"} {
		if !ClosedHeader(n) {
			t.Errorf("%s", n)
		}
	}
	for _, n := range []string{"Podos", "Podosx-A", "X-Podos-A", "Server", "X-Frame-Options", "Content-Type"} {
		if ClosedHeader(n) {
			t.Errorf("%s is closed", n)
		}
	}
	if !slices.IsSorted(ClosedResponseHeaders) {
		t.Error("keep the list sorted")
	}
}

// A rule that Check accepts, resolved by hand, is accepted by CheckFields:
// the two validators hold one set of limits.
func TestCheckAndCheckFieldsAgreeOnLimits(t *testing.T) {
	maxNames := &WireHeaders{}
	for i := 0; i < MaxHeaderNames; i++ {
		maxNames.Set = append(maxNames.Set, [2]string{fmt.Sprintf("X-N%02d", i), "v"})
	}
	if ps := CheckFields(Fields{ResponseHeaders: maxNames}); len(ps) > 0 {
		t.Errorf("16 names: %v", ps)
	}
	maxNames.Set = append(maxNames.Set, [2]string{"X-N16", "v"})
	if ps := CheckFields(Fields{ResponseHeaders: maxNames}); !has(ps, "response_headers") {
		t.Errorf("17 names: %v", ps)
	}
	if ps := CheckFields(Fields{Allow: manyRanges(MaxRanges), AllowSet: true, Deny: manyRanges(MaxRanges)}); len(ps) > 0 {
		t.Errorf("32 and 32: %v", ps)
	}
	if ps := CheckFields(Fields{Allow: manyRanges(MaxRanges + 1), AllowSet: true}); !has(ps, "allow") {
		t.Errorf("33: %v", ps)
	}
}
