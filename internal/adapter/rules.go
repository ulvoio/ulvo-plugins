package adapter

import (
	"errors"
	"slices"
	"strings"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The rule fields of protocol 0.3 (PROTOCOL.md, section 13.12) are checked
// again here, once for both proxy plugins: a route whose field is refused is
// installed closed and named in the answer of apply; every other route is
// applied.

// RuleSplit is a table's routes sorted by the check of their rule fields.
type RuleSplit struct {
	// Table is the table to install: a copy of the one received in which every
	// refused route is CLOSED. A closed route keeps its id, host, path and
	// Exact (so its key stays in the lookup and never falls through to a
	// shorter, more open route) and has no backends, no to_daemon and no other
	// rule field: it answers 503 like a route with no replica. The slice
	// Routes is new; the table's other slices are shared.
	Table sdk.ProxyTable
	// Refused names the closed routes, in the table's order, for
	// sdk.ProxyApplied.Refused. Reason is at most sdk.MaxRefusedReason bytes.
	Refused []sdk.ProxyRefusedRoute
	// RuleRoutes is the number of routes of Table that carry rule fields (the
	// closed ones are not counted: they were not loaded). It is the
	// sdk.ProxyApplied.RuleRoutes of a successful apply.
	RuleRoutes int
}

// ErrVisitorAddressHeader is the refusal of a table that has address rules
// and names a visitor address header: the peer of the socket is the only
// address a rule sees.
var ErrVisitorAddressHeader = errors.New("policy.visitor_address_header is set, and a route has an address rule: a rule sees the peer of the connection only")

// SplitRules checks the rule fields of every route of t with
// [pathrule.CheckFields] and splits the table into routes to install and
// routes to install closed. The error is the refusal of the WHOLE table
// (today only [ErrVisitorAddressHeader]); a refused rule field never fails
// the table.
//
// It is SplitRulesWith with no round 15f-2 feature declared.
func SplitRules(t sdk.ProxyTable) (RuleSplit, error) { return SplitRulesWith(t, nil) }

// ReasonFeatureNotDeclared is the Reason of a route closed because it carries
// a round 15f-2 field of a feature the plugin did not declare. The Field names
// the field.
const ReasonFeatureNotDeclared = "feature not declared: route closed"

// SplitRulesWith is [SplitRules] for a plugin that declared the features
// given. A route that carries a round 15f-2 field (auth, rate, max_requests,
// cookies, request_headers, or a response timeout of 3600) of a feature that
// is not declared is closed, so a plugin that does not act on the field never
// serves the route open. The check of the field comes first.
func SplitRulesWith(t sdk.ProxyTable, declared []string) (RuleSplit, error) {
	out := RuleSplit{Table: t}
	valid, failed, auth, refused, err := checkAuthList(t.Auth)
	if err != nil {
		return RuleSplit{}, err
	}
	out.Table.Auth = auth
	out.Refused = refused
	out.Table.Routes = make([]sdk.ProxyRoute, len(t.Routes))
	for i, r := range t.Routes {
		if t.Policy.VisitorAddressHeader != "" && hasAddressRule(r) {
			return RuleSplit{}, ErrVisitorAddressHeader
		}
		f := Fields(r)
		ps := pathrule.CheckFields(f)
		if len(ps) == 0 {
			ps = pathrule.CheckLongTimeout(f, r.ResponseTimeoutSeconds)
		}
		if len(ps) > 0 {
			out.Table.Routes[i] = closed(r)
			out.Refused = append(out.Refused, sdk.ProxyRefusedRoute{ID: r.ID, Field: ps[0].Field, Reason: reason(ps)})
			continue
		}
		if need := missingFeature(r, declared); need != "" {
			out.Table.Routes[i] = closed(r)
			out.Refused = append(out.Refused, sdk.ProxyRefusedRoute{ID: r.ID, Field: need, Reason: ReasonFeatureNotDeclared})
			continue
		}
		if r.Auth != "" && !valid[r.Auth] {
			why := ReasonAuthMissing
			if failed[r.Auth] {
				why = sdk.ProxyRefusedAuthNotWritten
			}
			out.Table.Routes[i] = closed(r)
			out.Refused = append(out.Refused, sdk.ProxyRefusedRoute{ID: r.ID, Field: "auth", Reason: why})
			continue
		}
		out.Table.Routes[i] = r
		if HasRuleFields(r) {
			out.RuleRoutes++
		}
	}
	return out, nil
}

// ReasonAuthMissing is the Reason of a route closed because the auth record it
// names is not in the table's auth list.
const ReasonAuthMissing = "auth record not in the table"

// ErrDuplicateAuth is the refusal of a table whose auth list holds two records
// of one id; ErrTooManyAuth of one that holds more than the server's cap.
var (
	ErrDuplicateAuth = errors.New("two auth records have the same id")
	ErrTooManyAuth   = errors.New("more auth records than the server cap")
)

// AuthRecord returns a wire auth record in the form of pathrule.
func AuthRecord(a sdk.ProxyAuthRecord) pathrule.AuthRecord {
	out := pathrule.AuthRecord{ID: a.ID, Realm: a.Realm, Key: a.Key, Users: make([]pathrule.AuthUser, len(a.Users))}
	for i, u := range a.Users {
		out.Users[i] = pathrule.AuthUser{Name: u.Name, Hash: u.Hash}
	}
	return out
}

// checkAuthList runs pathrule.CheckAuth on every record. valid is the set of
// ids of the good ones, failed the ids of the bad ones; auth is the list
// without the bad ones (a new slice); refused names each bad record by id with
// sdk.ProxyRefusedAuthNotWritten (it is deleted, never left in force). No
// record content enters a reason.
func checkAuthList(in []sdk.ProxyAuthRecord) (valid, failed map[string]bool, auth []sdk.ProxyAuthRecord, refused []sdk.ProxyRefusedRoute, err error) {
	if len(in) > pathrule.MaxServerAuthRecords {
		return nil, nil, nil, nil, ErrTooManyAuth
	}
	valid, failed = map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	for _, a := range in {
		if seen[a.ID] {
			return nil, nil, nil, nil, ErrDuplicateAuth
		}
		seen[a.ID] = true
		if len(pathrule.CheckAuth(AuthRecord(a))) > 0 {
			failed[a.ID] = true
			refused = append(refused, sdk.ProxyRefusedRoute{ID: a.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
			continue
		}
		valid[a.ID] = true
		auth = append(auth, a)
	}
	return valid, failed, auth, refused, nil
}

// RefuseAuth is what a plugin does when it cannot write the auth records ids
// (a full zone, a failed write): the records are removed from Table.Auth, every
// route that names one is closed, and each record and route is named in Refused
// with sdk.ProxyRefusedAuthNotWritten, so that an old password never stays in
// force. The plugin installs the changed Table (it must delete a record it
// already holds under that id). Safe to call again with the same ids.
func (s *RuleSplit) RefuseAuth(ids ...string) {
	if len(ids) == 0 {
		return
	}
	gone := map[string]bool{}
	for _, id := range ids {
		gone[id] = true
	}
	var keep []sdk.ProxyAuthRecord
	for _, a := range s.Table.Auth {
		if gone[a.ID] {
			s.Refused = append(s.Refused, sdk.ProxyRefusedRoute{ID: a.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
			continue
		}
		keep = append(keep, a)
	}
	s.Table.Auth = keep
	routes := slices.Clone(s.Table.Routes)
	for i, r := range routes {
		if r.Auth == "" || !gone[r.Auth] {
			continue
		}
		if HasRuleFields(r) {
			s.RuleRoutes--
		}
		routes[i] = closed(r)
		s.Refused = append(s.Refused, sdk.ProxyRefusedRoute{ID: r.ID, Field: "auth", Reason: sdk.ProxyRefusedAuthNotWritten})
	}
	s.Table.Routes = routes
}

// Fields returns the rule fields of a route in the form of pathrule, the one
// both the core and the plugins check.
func Fields(r sdk.ProxyRoute) pathrule.Fields {
	f := pathrule.Fields{
		Exact: r.Exact, Rewrite: r.Rewrite, NoDefaultHeaders: r.NoDefaultHeaders,
		Allow: r.Allow, AllowSet: r.AllowSet, Deny: r.Deny,
	}
	if a := r.Answer; a != nil {
		f.Answer = &pathrule.Answer{Status: a.Status, Location: a.Location, KeepPath: a.KeepPath}
	}
	if h := r.ResponseHeaders; h != nil {
		f.ResponseHeaders = &pathrule.WireHeaders{Set: h.Set, Add: h.Add, Remove: h.Remove}
	}
	f.Auth = r.Auth
	if x := r.Rate; x != nil {
		f.Rate = &pathrule.RateLimit{ID: x.ID, Requests: x.Requests, PerSeconds: x.PerSeconds}
	}
	if x := r.MaxRequests; x != nil {
		f.MaxRequests = &pathrule.InFlight{ID: x.ID, Requests: x.Requests}
	}
	if x := r.Cookies; x != nil {
		f.Cookies = &pathrule.Cookies{Secure: x.Secure, HTTPOnly: x.HTTPOnly, SameSite: x.SameSite}
	}
	if x := r.RequestHeaders; x != nil {
		f.RequestHeaders = &pathrule.WireReqHeaders{Set: x.Set, Remove: x.Remove}
	}
	return f
}

// FeatureOf names, for the round 15f-2 fields of f and a response timeout, the
// field and the feature each needs, in a fixed order: [field, feature] pairs.
// A field that is not set is not listed.
func FeatureOf(f pathrule.Fields, timeoutSeconds int) [][2]string {
	var out [][2]string
	if f.Auth != "" {
		out = append(out, [2]string{"auth", sdk.FeaturePassword})
	}
	if f.Rate != nil {
		out = append(out, [2]string{"rate", sdk.FeatureRate})
	}
	if f.MaxRequests != nil {
		out = append(out, [2]string{"max_requests", sdk.FeatureMaxRequests})
	}
	if f.Cookies != nil {
		out = append(out, [2]string{"cookies", sdk.FeatureCookies})
	}
	if f.RequestHeaders != nil {
		out = append(out, [2]string{"request_headers", sdk.FeatureRequestHeaders})
	}
	if timeoutSeconds > pathrule.MaxPlainTimeout {
		out = append(out, [2]string{"timeout", sdk.FeatureLongTimeout})
	}
	return out
}

// missingFeature returns the field of the first round 15f-2 field of r whose
// feature is not in declared, or "".
func missingFeature(r sdk.ProxyRoute, declared []string) string {
	for _, p := range FeatureOf(Fields(r), r.ResponseTimeoutSeconds) {
		if !slices.Contains(declared, p[1]) {
			return p[0]
		}
	}
	return ""
}

// HasRuleFields reports whether a route carries any rule field (any field of
// protocol 0.3 on a route): the routes counted in RuleRoutes.
func HasRuleFields(r sdk.ProxyRoute) bool {
	return r.Exact || r.Rewrite != "" || r.Answer != nil || r.ResponseHeaders != nil ||
		len(r.NoDefaultHeaders) > 0 || r.AllowSet || len(r.Allow) > 0 || len(r.Deny) > 0 ||
		r.Auth != "" || r.Rate != nil || r.MaxRequests != nil || r.Cookies != nil || r.RequestHeaders != nil
}

func hasAddressRule(r sdk.ProxyRoute) bool { return r.AllowSet || len(r.Allow) > 0 || len(r.Deny) > 0 }

// closed returns r without backends, daemon key and rule fields, but with its
// key (host, path, Exact) kept.
func closed(r sdk.ProxyRoute) sdk.ProxyRoute {
	r.Backends = []sdk.ProxyBackend{}
	r.ToDaemon = ""
	r.Rewrite, r.Answer, r.ResponseHeaders, r.NoDefaultHeaders = "", nil, nil, nil
	r.Allow, r.AllowSet, r.Deny = nil, false, nil
	r.Auth, r.Rate, r.MaxRequests, r.Cookies, r.RequestHeaders = "", nil, nil, nil, nil
	return r
}

// reason joins the problems into one line of at most sdk.MaxRefusedReason bytes
// that cuts on a character border.
func reason(ps []pathrule.Problem) string {
	var parts []string
	for _, p := range ps {
		if p.Field == "" {
			parts = append(parts, p.Text)
		} else {
			parts = append(parts, p.Field+": "+p.Text)
		}
	}
	s := strings.ToValidUTF8(strings.Join(parts, "; "), "?")
	if len(s) <= sdk.MaxRefusedReason {
		return s
	}
	cut := sdk.MaxRefusedReason
	for cut > 0 && s[cut]&0xC0 == 0x80 { // do not cut inside a character
		cut--
	}
	return s[:cut]
}
