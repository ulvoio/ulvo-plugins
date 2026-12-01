package sdktest

import (
	"fmt"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The vector groups of round 15f-2 that the vectors file does not hold (the
// requests need repeat, peers, answer headers of the backend or windows; a
// core change to the file is the join's to decide). The pure groups (cache,
// cookie, basic, client_key, window) are read from the file where they exist.

func groupCachePrivate() ruleGroup {
	fx := newAuthFix("/p", "alice")
	right := fx.auth(fx.user(0))
	g := ruleGroup{tables: map[string]ruleTable{"cache": pwTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{bk.route("r-root", pwHost, "", "a"), withAuth(bk.route("r-p", pwHost, "/p", "b"), fx)}
	})}}
	hdrOut := func(v string) pathrule.VectorWant {
		w := okAuth("r-p", "b", "/p")
		w.Headers = map[string]string{"cache-control": v}
		return w
	}
	one := func(name, in string, present bool, out string) {
		q := rq("cache/"+name+"/443", "cache", "https", pwHost, "/p", hdrOut(out)).hdr("Authorization", right)
		if present {
			q = q.backendHeaders("Cache-Control", in)
		}
		g.reqs = append(g.reqs, q)
	}
	// the contract's examples, written out
	one("public_max_age", "public, max-age=600", true, "max-age=600, private")
	one("s_maxage_removed", "public, s-maxage=60, max-age=10", true, "max-age=10, private")
	one("no_store_kept", "no-store", true, "no-store")
	one("private_kept", "private, max-age=60", true, "private, max-age=60")
	one("none_becomes_private", "", false, "private")
	// the file's cache vectors, each through a real backend
	if v, err := pathrule.LoadVectors(rules15fJSON); err == nil {
		for i, c := range v.Cache {
			if c.Present && c.In == "" {
				continue // an empty Cache-Control line: the runner's backend cannot tell it from none
			}
			one(fmt.Sprintf("vector_%02d", i), c.In, c.Present, c.Out)
		}
	}
	// a route without a password is unchanged
	g.reqs = append(g.reqs,
		rq("cache/no_password_unchanged/443", "cache", "https", pwHost, "/x", func() pathrule.VectorWant {
			w := served("r-root", "a", "/x")
			w.Headers = map[string]string{"cache-control": "public, max-age=600"}
			return w
		}()).backendHeaders("Cache-Control", "public, max-age=600"),
		rq("cache/no_password_none_stays_none/443", "cache", "https", pwHost, "/x", func() pathrule.VectorWant {
			w := served("r-root", "a", "/x")
			w.Absent = []string{"Cache-Control"}
			return w
		}()),
		// a 401 carries no-store whatever the route
		rq("cache/401_no_store/443", "cache", "https", pwHost, "/p", w401("r-p")),
	)
	return g
}

func groupStripBasic() ruleGroup {
	fx := newAuthFix("/", "alice")
	basicV := fx.auth(fx.user(0))
	g := ruleGroup{tables: map[string]ruleTable{
		"strip": pwTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
			return []sdk.ProxyRoute{withAuth(bk.route("r-root", pwHost, "", "b"), fx), bk.route("r-health", pwHost, "/health", "a")}
		}),
		// a host without a password: the header is the application's
		"nostrip": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
			return f.table([]sdk.ProxyHost{f.tlsHost(pwHost, false, false)}, bk.route("r-root", pwHost, "", "a"))
		},
	}}
	up := func(route, backend, upstream, auth string) pathrule.VectorWant {
		w := served(route, backend, upstream)
		w.UpstreamHeaders = map[string]string{"Authorization": auth}
		return w
	}
	g.reqs = append(g.reqs,
		rq("strip/basic_removed_on_open_path/443", "strip", "https", pwHost, "/health", okAuth("r-health", "a", "/health")).hdr("Authorization", basicV),
		rq("strip/lower_case_scheme_removed/443", "strip", "https", pwHost, "/health", okAuth("r-health", "a", "/health")).hdr("Authorization", "basic dGVzdDp0ZXN0"),
		// a Basic credential after another scheme in one comma-joined value is one too
		rq("strip/basic_after_bearer_removed/443", "strip", "https", pwHost, "/health", okAuth("r-health", "a", "/health")).hdr("Authorization", "Bearer test-token-0001, Basic dGVzdDp0ZXN0"),
		rq("strip/bearer_passes_on_open_path/443", "strip", "https", pwHost, "/health", up("r-health", "a", "/health", "Bearer test-token-0001")).hdr("Authorization", "Bearer test-token-0001"),
		rq("nostrip/basic_passes/443", "nostrip", "https", pwHost, "/x", up("r-root", "a", "/x", "Basic dGVzdDp0ZXN0")).hdr("Authorization", "Basic dGVzdDp0ZXN0"),
		rq("nostrip/bearer_passes/443", "nostrip", "https", pwHost, "/x", up("r-root", "a", "/x", "Bearer test-token-0001")).hdr("Authorization", "Bearer test-token-0001"),
	)
	return g
}

// rateHost is a plain host (no TLS handshake: the second-wide windows need
// the requests quick).
const rateHost = "rate.example.test"

func groupRateBorder() ruleGroup {
	fx := newAuthFix("/pw", "alice")
	right := fx.auth(fx.user(0))
	g := ruleGroup{tables: map[string]ruleTable{"rate": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		tbl := f.table([]sdk.ProxyHost{plainHost(rateHost)},
			bk.route("r-root", rateHost, "", "b"),
			withRate(bk.route("r-lim", rateHost, "/lim", "a"), rid("lim"), 5, 60),
			withRate(func() sdk.ProxyRoute { r := bk.route("r-pw", rateHost, "/pw", "a"); r.Auth = fx.id; return r }(), rid("pw"), 3, 60),
			withRate(bk.route("r-s1", rateHost, "/s1", "a"), rid("shared"), 4, 60),
			withRate(bk.route("r-s2", rateHost, "/s2", "a"), rid("shared"), 4, 60),
			withRate(bk.route("r-sec", rateHost, "/sec", "a"), rid("sec"), 3, 1),
		)
		tbl.Auth = []sdk.ProxyAuthRecord{fx.record()}
		tbl.Hosts[0].StripBasic = true
		return tbl
	}}}
	win := func(q ruleVec) ruleVec { return q.win(lockWin, lockRoom()) }
	limited := func(route string) pathrule.VectorWant { return w429(route, sdk.ReasonRate) }
	after429 := retryIn(1, 60, "429 Too Many Requests")
	g.reqs = append(g.reqs,
		// N pass, N+1 is 429 with Retry-After; the 429 requests count too
		win(rq("rate/n_pass/80", "rate", "http", rateHost, "/lim", served("r-lim", "a", "/lim")).peer("127.0.0.31").rep(5, "a", 4)),
		win(rq("rate/n_plus_1_is_429/80", "rate", "http", rateHost, "/lim", limited("r-lim")).peer("127.0.0.31").after(after429)),
		win(rq("rate/still_429/80", "rate", "http", rateHost, "/lim", limited("r-lim")).peer("127.0.0.31").after(after429)),
		// per client key
		win(rq("rate/other_client_passes/80", "rate", "http", rateHost, "/lim", served("r-lim", "a", "/lim")).peer("127.0.0.32")),
		// a 401 is not counted: ten asks without credentials, then the 3 of the limit pass
		win(rq("rate/401_not_counted/80", "rate", "http", rateHost, "/pw", func() pathrule.VectorWant {
			w := w401("r-pw")
			w.Headers = map[string]string{"cache-control": "no-store"} // the realm is the record's
			return w
		}()).peer("127.0.0.33").rep(10, "", 0)),
		win(rq("rate/right_after_401s/80", "rate", "http", rateHost, "/pw", okAuth("r-pw", "a", "/pw")).peer("127.0.0.33").hdr("Authorization", right).rep(3, "a", 2)),
		win(rq("rate/over_after_401s/80", "rate", "http", rateHost, "/pw", limited("r-pw")).peer("127.0.0.33").hdr("Authorization", right)),
		// one count for the two paths that inherit one rate
		win(rq("rate/shared_s1/80", "rate", "http", rateHost, "/s1", served("r-s1", "a", "/s1")).peer("127.0.0.34").rep(2, "a", 1)),
		win(rq("rate/shared_s2/80", "rate", "http", rateHost, "/s2", served("r-s2", "a", "/s2")).peer("127.0.0.34").rep(2, "a", 1)),
		win(rq("rate/shared_s1_429/80", "rate", "http", rateHost, "/s1", limited("r-s1")).peer("127.0.0.34")),
		win(rq("rate/shared_s2_429/80", "rate", "http", rateHost, "/s2", limited("r-s2")).peer("127.0.0.34")),
		// a window of one second: 3 pass, the 4th is 429 with Retry-After 1, the next second passes
		rq("rate/per_second_4th_429/80", "rate", "http", rateHost, "/sec", limited("r-sec")).peer("127.0.0.35").rep(4, "a", 3).
			win(1, 700*time.Millisecond).after(retryIn(1, 1, "429 Too Many Requests")),
		rq("rate/per_second_next_window/80", "rate", "http", rateHost, "/sec", served("r-sec", "a", "/sec")).peer("127.0.0.35").
			win(1, 999*time.Millisecond),
	)
	return g
}

func groupGuardedLimits() ruleGroup {
	g := ruleGroup{tables: map[string]ruleTable{
		// a rate on /login guards the host (the core sends guarded)
		"guard_rate": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
			h := f.tlsHost(pwHost, false, false)
			h.Guarded = true
			return f.table([]sdk.ProxyHost{h}, bk.route("r-0", pwHost, "", "a"),
				withRate(bk.route("r-login", pwHost, "/login", "b"), rid("login"), 1000, 60))
		},
		// a rate on / alone does not
		"root_rate": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
			return f.table([]sdk.ProxyHost{f.tlsHost(pwHost, false, false)},
				withRate(bk.route("r-root", pwHost, "", "a"), rid("root"), 1000, 60))
		},
	}}
	// one table after the other: both hold a route r-0, and a request line is
	// kept for a route the next table still holds
	spellings := []string{"/login;x=1", "//login", "/login%2Fx"}
	for _, raw := range spellings {
		g.reqs = append(g.reqs, rq("guarded_rate/odd_spelling_400/"+raw+"/443", "guard_rate", "https", pwHost, raw, answered(400, "", "")))
	}
	g.reqs = append(g.reqs, rq("guarded_rate/clean_login_served/443", "guard_rate", "https", pwHost, "/login", served("r-login", "b", "/login")))
	for _, raw := range spellings {
		g.reqs = append(g.reqs, rq("rootrate/spelling_served/"+raw+"/443", "root_rate", "https", pwHost, raw, served("r-root", "a", raw)))
	}
	return g
}
