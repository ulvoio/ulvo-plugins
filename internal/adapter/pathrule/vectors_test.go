package pathrule

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// The vectors file is at testdata/ in the core and under sdk/sdktest/testdata/
// in the plugins repository; this test file is the same in both.
func readVectors(t *testing.T) []byte {
	t.Helper()
	for _, p := range []string{"testdata/rules15f.json", "../../../sdk/sdktest/testdata/rules15f.json"} {
		if b, err := os.ReadFile(p); err == nil {
			return b
		}
	}
	t.Fatal("rules15f.json not found")
	return nil
}

func TestVectorsFileHash(t *testing.T) {
	sum := sha256.Sum256(readVectors(t))
	if got := hex.EncodeToString(sum[:]); got != VectorsSHA256 {
		t.Fatalf("rules15f.json has SHA-256 %s; VectorsSHA256 is %s (change both repositories together)", got, VectorsSHA256)
	}
}

func loadVectors(t *testing.T) Vectors {
	t.Helper()
	v, err := LoadVectors(readVectors(t))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectorsPureGroups(t *testing.T) {
	v := loadVectors(t)
	for _, f := range v.Run() {
		t.Error(f)
	}
	if len(v.Clean) < 60 || len(v.Hosts) < 30 || len(v.Encode) < 20 || len(v.Accept) < 25 || len(v.Refuse) < 90 {
		t.Errorf("the file is thin: clean %d hosts %d encode %d accept %d refuse %d", len(v.Clean), len(v.Hosts), len(v.Encode), len(v.Accept), len(v.Refuse))
	}
	if len(v.Basic) < 25 || len(v.AuthID) < 6 || len(v.AuthHash) < 6 || len(v.ClientKey) < 10 || len(v.Window) < 8 || len(v.Cookie) < 25 || len(v.Cache) < 15 {
		t.Errorf("the 15f-2 groups are thin: basic %d auth_id %d auth_hash %d client_key %d window %d cookie %d cache %d",
			len(v.Basic), len(v.AuthID), len(v.AuthHash), len(v.ClientKey), len(v.Window), len(v.Cookie), len(v.Cache))
	}
}

// Every password request vector says that the backend never sees
// Authorization (review S10), except the one that shows a Bearer one passing
// on a route without a password, and the redirect before any route.
func TestVectorsPasswordRequestsAbsentUpstream(t *testing.T) {
	v := loadVectors(t)
	n := 0
	for _, q := range v.Requests {
		if q.Group != "rules2_password" {
			continue
		}
		n++
		if q.Want.UpstreamHeaders["Authorization"] != "" {
			continue
		}
		if !slices.Contains(q.Want.AbsentUpstream, "authorization") {
			t.Errorf("%s: absent_upstream lacks authorization", q.Name)
		}
	}
	if n < 15 {
		t.Errorf("only %d password requests", n)
	}
}

// The groups the core can run now are run, the others are skipped with a
// named reason; no request is in a group nobody accounts for.
func TestVectorsGroupsAreRunOrSkippedWithAReason(t *testing.T) {
	v := loadVectors(t)
	run, skipped := map[string]int{}, map[string]string{}
	for _, q := range v.Requests {
		if r := GroupSkipReason(q.Group); r != "" {
			skipped[q.Group] = r
		} else {
			run[q.Group]++
		}
	}
	if len(run) == 0 || skipped["rules2_password"] == "" || skipped["rules2_request_headers"] == "" || skipped["rules3_case"] == "" {
		t.Errorf("run %v skipped %v", run, skipped)
	}
	for g := range skipped {
		t.Logf("skipped %s: %s", g, skipped[g])
	}
}

// The 15f-2 files are checked by the generator's own rules too: tables are
// sound and the closed request header list is spelled the same here and in the
// refuse vectors.
func TestVectorsRefuseEveryClosedRequestHeader(t *testing.T) {
	v := loadVectors(t)
	names := map[string]bool{}
	for _, r := range v.Refuse {
		if h := r.Fields.RequestHeaders; h != nil {
			for _, kv := range h.Set {
				names[strings.ToLower(kv[0])] = true
			}
			for _, n := range h.Remove {
				names[strings.ToLower(n)] = true
			}
		}
	}
	for _, n := range ClosedRequestHeaders {
		if !names[n] {
			t.Errorf("no refuse vector for the closed request header %s", n)
		}
	}
}

// Every spelling of the review's first conformance case is in the file, on
// both ports, against a guarded and an unguarded host.
func TestVectorsHoldTheEighteenSpellings(t *testing.T) {
	v := loadVectors(t)
	n := map[string]int{}
	for _, q := range v.Requests {
		n[q.Group+"/"+q.Scheme]++
	}
	for _, k := range []string{"rules_clean_path_guarded/http", "rules_clean_path_guarded/https", "rules_clean_path_unguarded/http", "rules_clean_path_unguarded/https"} {
		if n[k] < 18 {
			t.Errorf("%s has %d requests, want at least 18", k, n[k])
		}
	}
	for _, g := range []string{"rules_exact_and_prefix", "rules_exact_host_no_wildcard"} {
		if n[g+"/https"] == 0 {
			t.Errorf("group %s has no request", g)
		}
	}
}

func TestLoadVectorsRefusesBadFiles(t *testing.T) {
	good := string(readVectors(t))
	for name, bad := range map[string]string{
		"version":       strings.Replace(good, `"version": 3`, `"version": 1`, 1),
		"unknown key":   strings.Replace(good, `"version": 3,`, `"version": 3, "extra": 1,`, 1),
		"closed list":   strings.Replace(good, `"connection",`, ``, 1),
		"peer":          strings.Replace(good, `"peer":"127.0.0.1"`, `"peer":"10.9.9.9"`, 1),
		"unknown table": strings.Replace(good, `"table":"guard_admin"`, `"table":"nope"`, 1),
		"not json":      "{",
	} {
		if _, err := LoadVectors([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// refRequest is a reference evaluation of a vector request against its table,
// written from the rules of the round's design with this package's functions.
// It proves the wants of the file for the groups it covers (no rule answers,
// no rewrite): the same file is run against the real proxies and the core's
// tester elsewhere.
func refRequest(t *testing.T, tab VectorTable, q VectorRequest) VectorWant {
	t.Helper()
	path, _, _ := strings.Cut(q.Raw, "?")
	clean, ok := CleanPath(path)
	if !ok {
		return VectorWant{Status: 400, Reason: "bad_request"}
	}
	key, ok := HostKey(q.Host)
	if !ok {
		return VectorWant{Status: 404}
	}
	var host *VectorHost
	for i := range tab.Hosts {
		if tab.Hosts[i].Host == key {
			host = &tab.Hosts[i]
		}
	}
	pattern := key
	if host == nil { // the wildcard only for a host that has no entry of its own
		if i := strings.IndexByte(key, '.'); i > 0 {
			pattern = "*" + key[i:]
			for j := range tab.Hosts {
				if tab.Hosts[j].Host == pattern {
					host = &tab.Hosts[j]
				}
			}
		}
	}
	if host == nil {
		return VectorWant{Status: 404}
	}
	if host.Guarded && Ambiguous(path) {
		return VectorWant{Status: 400, Reason: "bad_request"}
	}
	k := Key(clean)
	var best *VectorRoute
	for i := range tab.Routes {
		r := &tab.Routes[i]
		if r.Host != host.Host || !Covers(r.Path, r.Exact, k) {
			continue
		}
		switch {
		case best == nil, r.Exact && !best.Exact, r.Exact == best.Exact && len(r.Path) > len(best.Path):
			best = r
		}
	}
	if host.Guarded { // round 15f-3: a guard met only in another case
		var gs []GuardPath
		for _, r := range tab.Routes {
			if r.Host == host.Host && r.Guards {
				gs = append(gs, GuardPath{Path: r.Path, Exact: r.Exact})
			}
		}
		matched, id := -1, ""
		if best != nil {
			matched, id = len(best.Path), best.ID
		}
		if _, ok := CaseShadowed(gs, k, matched); ok {
			return VectorWant{Status: 400, Route: id, Reason: "bad_request"}
		}
	}
	if best == nil {
		return VectorWant{Status: 404}
	}
	if q.Scheme == "http" && host.TLS != "off" && !best.AllowPlainHTTP {
		return VectorWant{Status: 308}
	}
	peer := netip.MustParseAddr(q.Peer)
	allow, err := ParseRanges(best.Allow)
	if err != nil {
		t.Fatal(err)
	}
	deny, err := ParseRanges(best.Deny)
	if err != nil {
		t.Fatal(err)
	}
	if !Allowed(best.AllowSet, allow, deny, Peer(peer)) {
		return VectorWant{Status: 403, Route: best.ID, Reason: "address"}
	}
	if best.Backend == "" {
		return VectorWant{Status: 503, Route: best.ID, Reason: "no_backend"}
	}
	return VectorWant{Status: 200, Route: best.ID, Backend: best.Backend, Upstream: q.Raw}
}

func TestVectorsRequestsAgainstTheReference(t *testing.T) {
	v := loadVectors(t)
	groups := map[string]bool{"rules_clean_path_guarded": true, "rules_clean_path_unguarded": true, "rules_exact_and_prefix": true, "rules_exact_host_no_wildcard": true, "rules3_case": true}
	n := 0
	for _, q := range v.Requests {
		if !groups[q.Group] {
			continue
		}
		got := refRequest(t, v.Tables[q.Table], q)
		w := q.Want
		if got.Status != w.Status || got.Route != w.Route || got.Backend != w.Backend || got.Upstream != w.Upstream || got.Reason != w.Reason {
			t.Errorf("%s: reference %+v, file %+v", q.Name, got, w)
		}
		if q.Group == "rules3_case" {
			n++
		}
	}
	if n < 30 {
		t.Errorf("only %d requests of rules3_case checked", n)
	}
}

// The table's own invariants: ids unique per table, a route's host is a host
// of the table, a route's allow list parses.
func TestVectorTablesAreSound(t *testing.T) {
	v := loadVectors(t)
	for name, tab := range v.Tables {
		ids := map[string]bool{}
		hosts := map[string]bool{}
		for _, h := range tab.Hosts {
			hosts[h.Host] = true
		}
		for _, r := range tab.Routes {
			if ids[r.ID] || !hosts[r.Host] {
				t.Errorf("table %s: route %s: duplicate id or unknown host", name, r.ID)
			}
			ids[r.ID] = true
			if _, err := ParseRanges(r.Allow); err != nil {
				t.Errorf("table %s: route %s: %v", name, r.ID, err)
			}
			if len(r.Allow) > 0 && !r.AllowSet {
				t.Errorf("table %s: route %s: allow without allow_set after load", name, r.ID)
			}
		}
	}
}
