package main

import (
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-2 fixes of the plugin's review items, at the level of the generated
// configuration and the checked table (the real proxy runs them in
// proxy-haproxy/fixh_test.go).

func fixText(t *testing.T) string {
	t.Helper()
	m := mustParse(t, testTable())
	return m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).cfg()
}

// The password lock is read without an entry and tracked only for a counted
// failure; a counted failure that cannot be tracked and a rate that cannot be
// tracked are 503 (sec M1, L1).
func TestFixPasswordTracksOnlyACountedFailure(t *testing.T) {
	cfg := fixText(t)
	for _, want := range []string{
		`{ var(txn.ql1),table_gpc0(st_authfail) ge 10 }`,
		`{ var(txn.ql2),table_gpc0(st_authfail48) ge 100 }`,
		`http-request track-sc0 var(txn.ql1) table st_authfail if { var(txn.auth_bad) -m found }`,
		`http-request track-sc1 var(txn.ql2) table st_authfail48 if { var(txn.auth_bad) -m found } { var(txn.qk48) -m found }`,
		`status 503 content-type text/plain string "service unavailable\n" if { var(txn.auth_bad) -m found } !{ sc_tracked(0) }`,
		`status 503 content-type text/plain string "service unavailable\n" if { var(txn.auth_bad) -m found } { var(txn.qk48) -m found } !{ sc_tracked(1) }`,
		`status 503 content-type text/plain string "service unavailable\n" if { var(txn.qrt) -m found } !{ sc_tracked(2) }`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	for _, line := range strings.Split(cfg, "\n") {
		if strings.Contains(line, "track-sc0") && !strings.Contains(line, "auth_bad") {
			t.Errorf("a request that is not a counted failure tracks the lock: %q", line)
		}
		if strings.Contains(line, "sc_get_gpc0(0)") || strings.Contains(line, "sc_get_gpc0(1)") {
			t.Errorf("the lock is read from a tracked counter: %q", line)
		}
	}
}

// The tables: st_busy has room for the cap of limited routes and an idle entry
// goes in 10 s (qa S1).
func TestFixBusyTable(t *testing.T) {
	cfg := fixText(t)
	if !strings.Contains(cfg, "backend st_busy from fdef\n    stick-table type string len 64 size 16384 expire 10s store gpc0") {
		t.Errorf("st_busy is not 16384 entries with expire 10s")
	}
}

// Two Authorization lines are a 400 before the password step (qa S6); the 400
// of the guard keeps its route (sec S6); the 513th slash is the guard's too
// (sec S7a); the redirect of a password route on a TLS host (sec S2); the HTML
// 400 of the parser is the plugin's file (sec S7b).
func TestFixFrontendRules(t *testing.T) {
	cfg := fixText(t)
	for _, want := range []string{
		`status 400 content-type text/plain string "bad request\n" if { req.fhdr_cnt(authorization) gt 1 }`,
		`{ path,field(514,/) -m found }`,
		`http-request set-var(txn.rd) int(1) if { var(txn.hf) -m sub t } { var(txn.id),map_str(/run/p/cfg/m/ra.map) -m found } !{ var(txn.id),map(/run/p/cfg/m/plainok.map) -m found }`,
		`errorfile 400 /run/p/cfg/400.http`,
		`"(^|,)[[:blank:]]*basic([[:blank:]]|,|\$)"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	if strings.Contains(cfg, "unset-var(txn.id) if { var(txn.ab)") {
		t.Errorf("the guard's 400 forgets the route again")
	}
	if !strings.HasSuffix(err400Text, "\r\n\r\nbad request\n") || !strings.Contains(err400Text, "Content-Length: 12\r\n") {
		t.Errorf("the 400 file is %q", err400Text)
	}
}

// The response timeout (sec S3): a route to a service has the value it was sent
// (up to 300 s); more than 300 s only with max_requests of 1 to 100, else the
// route is closed; over 3600 is no value; none is 60 s for a service and the
// long one for the daemon's routes.
func TestFixResponseTimeouts(t *testing.T) {
	mk := func(secs int, mr *sdk.ProxyInFlight, daemon string) *model {
		tb := testTable()
		r := tb.Routes[1] // r-api
		r.ResponseTimeoutSeconds, r.MaxRequests, r.ToDaemon = secs, mr, daemon
		if daemon != "" {
			r.Backends = nil
		}
		tb.Routes[1] = r
		return mustParse(t, tb)
	}
	inFlight := func(n int) *sdk.ProxyInFlight { return &sdk.ProxyInFlight{ID: "r-0000000000000001", Requests: n} }
	for _, c := range []struct {
		secs   int
		mr     *sdk.ProxyInFlight
		daemon string
		ms     int64
		closed bool
	}{
		{5, nil, "", 5000, false}, {300, nil, "", 300000, false}, {60, nil, "", 60000, false},
		{0, nil, "", 60000, false}, {0, nil, "server", 3600000, false},
		{301, nil, "", 301000, true}, {3600, nil, "", 3600000, true}, {3600, inFlight(101), "", 3600000, true},
		{3600, inFlight(100), "", 3600000, false}, {3600, inFlight(1), "", 3600000, false}, {1000, inFlight(5), "", 1000000, false},
	} {
		m := mk(c.secs, c.mr, c.daemon)
		if got := m.Routes["r-api"].TimeoutMS; got != c.ms {
			t.Errorf("timeout %d (max_requests %v, daemon %q): %d ms, want %d", c.secs, c.mr, c.daemon, got, c.ms)
		}
		closed := false
		for _, r := range m.Refused {
			if r.ID == "r-api" && r.Field == "timeout" {
				closed = true
			}
		}
		if closed != c.closed {
			t.Errorf("timeout %d (max_requests %v): closed %v, want %v", c.secs, c.mr, closed, c.closed)
		}
	}
	for _, secs := range []int{3601, 86400, -1} {
		tb := testTable()
		tb.Routes[1].ResponseTimeoutSeconds = secs
		if _, err := parse(tb); err == nil {
			t.Errorf("timeout %d was accepted", secs)
		}
	}
}

// A route path "" is the root, as nginx reads it and as the core's own "/" (qa L3).
func TestFixEmptyPathIsTheRoot(t *testing.T) {
	tb := testTable()
	tb.Routes[0].Path = ""
	m := mustParse(t, tb)
	if got := m.Routes["r-1"].Path; got != "/" {
		t.Fatalf("path %q, want /", got)
	}
	f := m.text(layout{Dir: "/d", Root: "/d/cfg"}, testListeners(), true)
	if !strings.Contains(f.Maps["route80"], "app.example.com/ r-1\n") {
		t.Errorf("route80.map: %q", f.Maps["route80"])
	}
}
