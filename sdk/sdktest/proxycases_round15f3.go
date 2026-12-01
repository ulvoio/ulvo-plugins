package sdktest

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The cases of round 15f-3 (PROTOCOL.md 13.12, "A guarded path in another
// case"): on a guarded host, a path that a route with guards covers only when
// folded is answered 400. A plugin that does not declare the feature "guard"
// skips them, with the reason printed.

// RunProxyRules3 runs the group "rules3" alone.
func RunProxyRules3(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyRules3Cases)
}

// ProxyRules3Cases lists the names of the cases of the group "rules3".
func ProxyRules3Cases() []string { return caseNames(proxyRules3Cases) }

var proxyRules3Cases = []pcase{
	// the vectors group rules3_case: tables case_hosts and case_closed, every
	// request compared as the rules2_ groups are (status, route, backend,
	// upstream, reason, the counter and the line of the 400)
	{"rules3_case", vectorCase("rules3_case", "guard")},
	{"rules3_case_table_change", caseRules3TableChange},
	{"rules3_case_refused_route_guards", caseRules3RefusedRouteGuards},
}

const caseHost = "case.example.test"

// caseTable is one plain host (guarded when guarded) with a root route and a
// route on /admin that guards when guards is set (a rule that sets an address
// range that the peer is inside of: the request is let through).
func caseTable(guarded, guards bool, extra ...func(*sdk.ProxyRoute)) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := plainHost(caseHost)
		h.Guarded = guarded
		adm := bk.route("r-admin", caseHost, "/admin", "a")
		if guards {
			adm = withAllow(adm, "127.0.0.0/8")
			adm.Guards = true
		}
		for _, e := range extra {
			e(&adm)
		}
		return f.table([]sdk.ProxyHost{h}, bk.route("r-root", caseHost, "", "b"), adm)
	}
}

// caseRules3TableChange: a guard added to /admin and removed again while
// requests run. /ADMIN is served by the root route before, 400 once the table
// with the guard is applied (never 200 under load, and again after more
// applies of it), and served again after the table without it.
func caseRules3TableChange(t *testing.T, f *pfx) {
	r := newR2(t, f, "guard", "address")
	without := r.table(caseTable(false, false))
	with := r.table(caseTable(true, true))
	status := func(path string) int { return r.get("http", caseHost, path, "").status }
	r.apply(without)
	if g := status("/ADMIN"); g != 200 {
		t.Fatalf("/ADMIN before the guard: %d, want 200", g)
	}
	r.apply(with)
	if g := status("/ADMIN"); g != 400 {
		t.Errorf("/ADMIN after the guard was added: %d, want 400", g)
	}
	if g := status("/admin"); g != 200 {
		t.Errorf("/admin (as written) with the guard: %d, want 200", g)
	}
	// requests run while the same table is applied again and again: not one
	// of them is served
	var wg sync.WaitGroup
	var served, total atomic.Int64
	stop := make(chan struct{})
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, _, err := r.rr.exchange(t, rq("", "", "http", caseHost, "/ADMIN", pathrule.VectorWant{}))
				if err != nil {
					continue
				}
				total.Add(1)
				if resp.StatusCode == 200 {
					served.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 5; i++ {
		r.apply(with)
	}
	close(stop)
	wg.Wait()
	if n := served.Load(); n > 0 {
		t.Errorf("/ADMIN was served %d times of %d while the table with the guard was applied again", n, total.Load())
	}
	r.apply(without)
	if g := status("/ADMIN"); g != 200 {
		t.Errorf("/ADMIN after the guard was removed: %d, want 200", g)
	}
}

// caseRules3RefusedRouteGuards: a route the plugin refuses (a field it must
// refuse closed) keeps its guards: its path answers 503 as written, and the
// other spelling of it is still 400.
func caseRules3RefusedRouteGuards(t *testing.T, f *pfx) {
	v, err := pathrule.LoadVectors(rules15fJSON)
	if err != nil {
		t.Fatal(err)
	}
	r := newR2(t, f, "guard")
	have := f.core.Hellos()[0].Features
	var bad *pathrule.RefuseVector
	for i, x := range v.Refuse {
		if x.Auth != nil || x.Timeout != 0 || x.Fields.Exact || !round15f2Vector(x.Fields, x.Auth, x.Timeout) {
			continue
		}
		ok := true
		for _, need := range featuresOf(x.Fields, x.Timeout) {
			ok = ok && containsString(have, need)
		}
		if ok {
			bad = &v.Refuse[i]
			break
		}
	}
	if bad == nil {
		t.Skip("no refuse vector that this plugin's features allow")
	}
	out := r.apply(r.table(func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h := plainHost(caseHost)
		h.Guarded = true
		x := bk.route("r-admin", caseHost, "/admin", "a")
		setFields(&x, bad.Fields)
		x.Guards = true
		return f.table([]sdk.ProxyHost{h}, bk.route("r-root", caseHost, "", "b"), x)
	}))
	refused := false
	for _, x := range out.Refused {
		refused = refused || x.ID == "r-admin"
	}
	if !refused {
		t.Fatalf("the route with the vector %s was not refused: the case cannot tell anything", bad.Name)
	}
	for _, c := range []struct {
		path string
		want int
	}{{"/admin", 503}, {"/ADMIN", 400}, {"/Admin/users", 400}, {"/%41dmin", 400}} {
		if g := r.get("http", caseHost, c.path, "").status; g != c.want {
			t.Errorf("%s beside a refused route with guards: %d, want %d", c.path, g, c.want)
		}
	}
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
