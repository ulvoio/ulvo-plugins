package sdktest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/adapter/pathrule"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The conformance group "rules2" (round 15f-2, PROTOCOL.md 13.13 and 14,
// contracts section 7): the password, the rate, the requests in flight, the
// cookie flags and the request headers. The cases that are one request after
// another are vector groups run by the same runner as round 15f-1 (the
// groups the vectors file holds are read from it, the others are written
// below in the same types; see the report for which); the others are Go cases.
//
// A case needs the features its fields use: a plugin whose hello lacks one
// skips that case with the feature's name. rules2_features_hello fails for a
// feature that is neither declared nor named in ProxyTarget.Skip as
// "feature:NAME" with the reason (a failed trial, a finding of the round).
//
// The cases that need an IPv6 source address (the /64 and /48 locks) need
// Linux and root: the runner adds a local route for 2001:db8::/32 on lo
// once; elsewhere those vectors skip with the reason.

// RunProxyRules2 runs the group "rules2" alone.
func RunProxyRules2(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyRules2Cases)
}

// ProxyRules2Cases lists the names of the cases of the group "rules2".
func ProxyRules2Cases() []string { return caseNames(proxyRules2Cases) }

var proxyRules2Cases = []pcase{
	{"rules2_features_hello", caseRules2FeaturesHello},
	{"rules2_password", caseRules2Password},
	{"rules2_password_lock", vectorCase("rules2_password_lock", "password")},
	{"rules2_password_inherited", vectorCase("rules2_password_inherited", "password")},
	{"rules2_password_lines_in_mode_off", caseRules2PasswordLinesInModeOff},
	{"rules2_password_timing", caseRules2PasswordTiming},
	{"rules2_auth_write_fails", caseRules2AuthWriteFails},
	{"rules2_cache_private", vectorCase("rules2_cache_private", "password")},
	{"rules2_strip_basic", vectorCase("rules2_strip_basic", "password")},
	{"rules2_rate_border", vectorCase("rules2_rate_border", "rate", "password")},
	{"rules2_in_flight", caseRules2InFlight},
	{"rules2_in_flight_lost", caseRules2InFlightLost},
	{"rules2_long_timeout", caseRules2LongTimeout},
	{"rules2_cookie_flags", caseRules2CookieFlags},
	{"rules2_request_headers", caseRules2RequestHeaders},
	{"rules2_order", caseRules2Order},
	{"rules2_guarded_limits", vectorCase("rules2_guarded_limits", "rate", "guard")},
	{"rules2_table_change_under_load", caseRules2TableChange},
	{"rules2_script_failure_closes", caseRules2ScriptFailure},
	{"rules2_table_at_caps", caseRules2TableAtCaps},
	{"rules2_secrets_never_logged", caseRules2SecretsNeverLogged},
	{"rules2_refuse_vectors", caseRules2RefuseVectors},
	// the fixes after the reviews (proxycases_round15f2_fixn.go)
	{"rules2_password_lock_visitors", caseRules2LockVisitors},
	{"rules2_authorization_lines", caseRules2AuthorizationLines},
	{"rules2_password_plain_http", vectorCase("rules2_password_plain_http", "password")},
	{"rules2_guard_400_counted", vectorCase("rules2_guard_400_counted", "guard")},
	{"rules2_zones_full", caseRules2ZonesFull},
	{"rules2_secret_rotation_in_force", caseRules2SecretRotationInForce},
	{"rules2_zones_full_rate", caseRules2ZonesFullRate},
	{"rules2_403_not_rate_counted", vectorCase("rules2_403_not_rate_counted", "rate", "address")},
}

// --- rules2_features_hello ---

// caseRules2FeaturesHello: every feature of round 15f-2 is declared, unless its
// trial failed and the target says so in Skip["feature:NAME"] (a finding of the
// round, which then must not be declared); the manifest and the hello say the
// same names.
func caseRules2FeaturesHello(t *testing.T, f *pfx) {
	hs := f.core.Hellos()
	if len(hs) != 1 {
		t.Fatalf("want one hello, got %d", len(hs))
	}
	have := hs[0].Features
	for _, name := range pathrule.Features[features15f1:] {
		if name == sdk.FeatureEdge || name == sdk.FeatureLock || name == sdk.FeatureConsole || name == sdk.FeatureWake {
			continue // optional: a plugin without the edge listener, the origin lock or the console route need not declare the feature (its group skips; the manifest comparison below still holds)
		}
		why, listed := f.skip["feature:"+name]
		switch declared := slices.Contains(have, name); {
		case listed && declared:
			t.Errorf("feature %s is in ProxyTarget.Skip (%s) but the hello declares it", name, why)
		case !listed && !declared:
			t.Errorf("the hello does not declare the feature %s: a plugin whose trial failed lists Skip[%q] with the reason", name, "feature:"+name)
		}
	}
	h, m := slices.Clone(have), slices.Clone(f.core.opts.Manifest.Features)
	slices.Sort(h)
	slices.Sort(m)
	if !slices.Equal(h, m) {
		t.Errorf("the manifest's [proxy] features are %v, the hello's are %v: they must be the same names", m, h)
	}
	for _, n := range h {
		if !slices.Contains(pathrule.Features, n) {
			t.Errorf("hello feature %q is not one of pathrule.Features", n)
		}
	}
}

// --- inline vector groups ---

func inlineRules2(group string) (ruleGroup, bool) {
	switch group {
	case "rules2_password_lock":
		return groupPasswordLock(), true
	case "rules2_password_inherited":
		return groupPasswordInherited(), true
	case "rules2_cache_private":
		return groupCachePrivate(), true
	case "rules2_strip_basic":
		return groupStripBasic(), true
	case "rules2_rate_border":
		return groupRateBorder(), true
	case "rules2_guarded_limits":
		return groupGuardedLimits(), true
	case "rules2_password_plain_http":
		return groupPasswordPlainHTTP(), true
	case "rules2_guard_400_counted":
		return groupGuard400Counted(), true
	case "rules2_403_not_rate_counted":
		return groupAddressNotRateCounted(), true
	}
	return ruleGroup{}, false
}

const lockWin = 60

func lockRoom() time.Duration { return 25 * time.Second }

func groupPasswordLock() ruleGroup {
	fx := newAuthFix("/admin", "alice")
	u := fx.user(0)
	g := ruleGroup{tables: map[string]ruleTable{"lock": pwTable([]authFix{fx}, func(bk *ruleBackends) []sdk.ProxyRoute {
		return []sdk.ProxyRoute{
			bk.route("r-root", pwHost, "", "b"),
			withAuth(bk.route("r-admin", pwHost, "/admin", "a"), fx),
			withAllow(withAuth(bk.route("r-guard", pwHost, "/guarded", "a"), fx), "127.0.0.50/32"),
		}
	})}}
	v := func(name, peer, raw string, want pathrule.VectorWant, hdr string) ruleVec {
		q := rq(name, "lock", "https", pwHost, raw, want).peer(peer).win(lockWin, lockRoom())
		if hdr != "" {
			q = q.hdr("Authorization", hdr)
		}
		return q
	}
	wrong, right := fx.wrong(u), fx.auth(u)
	add := func(l ...ruleVec) { g.reqs = append(g.reqs, l...) }
	locked := func(q ruleVec) ruleVec { return q.after(retryIn(1, 60, "429 Too Many Requests")) }

	// ten counted failures, then the lock: the right password is refused too
	add(v("lock/ten_failures/443", "127.0.0.11", "/admin", w401("r-admin"), wrong).rep(10, "", 0))
	add(locked(v("lock/eleventh_is_429/443", "127.0.0.11", "/admin", w429("r-admin", sdk.ReasonPassword), wrong)))
	add(locked(v("lock/right_password_is_429_too/443", "127.0.0.11", "/admin", w429("r-admin", sdk.ReasonPassword), right)))
	add(v("lock/other_client_passes/443", "127.0.0.12", "/admin", okAuth("r-admin", "a", "/admin"), right))
	// a request without credentials counts nothing
	add(v("lock/no_credentials_401/443", "127.0.0.13", "/admin", w401("r-admin"), "").rep(15, "", 0))
	add(v("lock/after_no_credentials_passes/443", "127.0.0.13", "/admin", okAuth("r-admin", "a", "/admin"), right))
	// a 403 counts nothing: 15 refused tries, then the same client signs in at /admin
	add(v("lock/403_refused/443", "127.0.0.14", "/guarded", answered(403, "r-guard", sdk.ReasonAddress), wrong).rep(15, "", 0))
	add(v("lock/after_403_passes/443", "127.0.0.14", "/admin", okAuth("r-admin", "a", "/admin"), right))
	// two peers of one /64 share a count, two /64s do not
	add(v("lock/v6_same_64_first/443", "2001:db8:64:1::1", "/admin", w401("r-admin"), wrong).rep(5, "", 0))
	add(v("lock/v6_same_64_second/443", "2001:db8:64:1::2", "/admin", w401("r-admin"), wrong).rep(5, "", 0))
	add(locked(v("lock/v6_same_64_shared/443", "2001:db8:64:1:7::9", "/admin", w429("r-admin", sdk.ReasonPassword), right)))
	add(v("lock/v6_other_64_failures/443", "2001:db8:64:2::1", "/admin", w401("r-admin"), wrong).rep(10, "", 0))
	add(v("lock/v6_other_64_passes/443", "2001:db8:64:3::1", "/admin", okAuth("r-admin", "a", "/admin"), right))
	// 100 failures from several /64s of one /48 lock the /48 (20 /64s, 5 each,
	// none locked alone); another /48 is not locked
	for i := 1; i <= 20; i++ {
		add(v(fmt.Sprintf("lock/v6_48_failures_%02d/443", i), fmt.Sprintf("2001:db8:48:%x::1", i), "/admin", w401("r-admin"), wrong).rep(5, "", 0))
	}
	add(locked(v("lock/v6_48_locked/443", "2001:db8:48:ff::1", "/admin", w429("r-admin", sdk.ReasonPassword), right)))
	add(v("lock/v6_other_48_passes/443", "2001:db8:49::1", "/admin", okAuth("r-admin", "a", "/admin"), right))
	// a v4-mapped peer is its IPv4
	add(v("lock/mapped_first/443", "::ffff:127.0.0.21", "/admin", w401("r-admin"), wrong).rep(5, "", 0))
	add(v("lock/mapped_ipv4_second/443", "127.0.0.21", "/admin", w401("r-admin"), wrong).rep(5, "", 0))
	add(locked(v("lock/mapped_shared/443", "::ffff:127.0.0.21", "/admin", w429("r-admin", sdk.ReasonPassword), right)))
	// the next window passes (last: it waits for the window to end)
	add(v("lock/window_locked/443", "127.0.0.30", "/admin", w401("r-admin"), wrong).rep(10, "", 0))
	add(locked(v("lock/window_429/443", "127.0.0.30", "/admin", w429("r-admin", sdk.ReasonPassword), right)))
	add(v("lock/next_window_passes/443", "127.0.0.30", "/admin", okAuth("r-admin", "a", "/admin"), right).win(lockWin, lockWin*time.Second))
	return g
}

func groupPasswordInherited() ruleGroup {
	fx := newAuthFix("/", "alice")
	ex := newAuthFix("/exact", "carol")
	ua, uc := fx.user(0), ex.user(0)
	const host2 = "pw2.example.test"
	g := ruleGroup{tables: map[string]ruleTable{"inh": func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		h1 := f.tlsHost(pwHost, true, false)
		h2 := f.tlsHost(host2, true, false)
		h1.Guarded, h1.StripBasic, h2.Guarded, h2.StripBasic = true, true, true, true
		exact := withAuth(bk.route("r-exact", pwHost, "/exact", "d"), ex)
		exact.Exact = true
		tbl := f.table([]sdk.ProxyHost{h1, h2},
			withAuth(bk.route("r-root", pwHost, "", "b"), fx),
			withAuth(bk.route("r-api", pwHost, "/api", "a"), fx), // inherits: the same record
			bk.route("r-health", pwHost, "/health", "c"),         // basic_auth = false
			exact,
			withAuth(bk.route("r-static", pwHost, "/static", "e"), fx), // a static service under the password
			withAuth(bk.route("r2-root", host2, "", "b"), fx),          // another host of the same rule: one record
		)
		tbl.Auth = []sdk.ProxyAuthRecord{fx.record(), ex.record()}
		return tbl
	}}}
	win := func(q ruleVec) ruleVec { return q.win(lockWin, lockRoom()) }
	add := func(l ...ruleVec) { g.reqs = append(g.reqs, l...) }
	wrong, right := fx.wrong(ua), fx.auth(ua)
	// one record and one lock for / and /api
	add(win(rq("inh/root_failures/443", "inh", "https", pwHost, "/", w401("r-root")).peer("127.0.0.40").hdr("Authorization", wrong)).rep(5, "", 0))
	add(win(rq("inh/api_failures/443", "inh", "https", pwHost, "/api", w401("r-api")).peer("127.0.0.40").hdr("Authorization", wrong)).rep(5, "", 0))
	add(win(rq("inh/shared_lock_root/443", "inh", "https", pwHost, "/", w429("r-root", sdk.ReasonPassword)).peer("127.0.0.40").hdr("Authorization", right)))
	add(win(rq("inh/shared_lock_api/443", "inh", "https", pwHost, "/api", w429("r-api", sdk.ReasonPassword)).peer("127.0.0.40").hdr("Authorization", right)))
	// two hosts of one rule: one record, one lock
	add(win(rq("inh/host1_failures/443", "inh", "https", pwHost, "/", w401("r-root")).peer("127.0.0.41").hdr("Authorization", wrong)).rep(5, "", 0))
	add(win(rq("inh/host2_failures/443", "inh", "https", host2, "/", w401("r2-root")).peer("127.0.0.41").hdr("Authorization", wrong)).rep(5, "", 0))
	add(win(rq("inh/two_hosts_shared_lock/443", "inh", "https", pwHost, "/", w429("r-root", sdk.ReasonPassword)).peer("127.0.0.41").hdr("Authorization", right)))
	// basic_auth = false on /health opens it, and a Basic header does not reach the backend
	add(rq("inh/health_open/443", "inh", "https", pwHost, "/health", served("r-health", "c", "/health")))
	add(rq("inh/health_open_with_basic/443", "inh", "https", pwHost, "/health", okAuth("r-health", "c", "/health")).peer("127.0.0.42").hdr("Authorization", right))
	// an exact route has its own password and passes nothing down
	add(rq("inh/exact_asks_own_password/443", "inh", "https", pwHost, "/exact", okAuth("r-exact", "d", "/exact")).peer("127.0.0.43").hdr("Authorization", ex.auth(uc)))
	add(rq("inh/exact_refuses_the_prefix_password/443", "inh", "https", pwHost, "/exact", w401("r-exact")).peer("127.0.0.43").hdr("Authorization", right))
	add(rq("inh/exact_child_asks_the_prefix_password/443", "inh", "https", pwHost, "/exact/child", okAuth("r-root", "b", "/exact/child")).peer("127.0.0.43").hdr("Authorization", right))
	add(rq("inh/exact_child_refuses_the_exact_password/443", "inh", "https", pwHost, "/exact/child", w401("r-root")).peer("127.0.0.43").hdr("Authorization", ex.auth(uc)))
	// a static route under a password asks it
	add(rq("inh/static_asks/443", "inh", "https", pwHost, "/static/x", w401("r-static")).peer("127.0.0.44"))
	add(rq("inh/static_right/443", "inh", "https", pwHost, "/static/x", okAuth("r-static", "e", "/static/x")).peer("127.0.0.44").hdr("Authorization", right))
	return g
}
