package adapter

import (
	"errors"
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
func SplitRules(t sdk.ProxyTable) (RuleSplit, error) {
	out := RuleSplit{Table: t}
	out.Table.Routes = make([]sdk.ProxyRoute, len(t.Routes))
	for i, r := range t.Routes {
		if t.Policy.VisitorAddressHeader != "" && hasAddressRule(r) {
			return RuleSplit{}, ErrVisitorAddressHeader
		}
		if ps := pathrule.CheckFields(Fields(r)); len(ps) > 0 {
			out.Table.Routes[i] = closed(r)
			out.Refused = append(out.Refused, sdk.ProxyRefusedRoute{ID: r.ID, Field: ps[0].Field, Reason: reason(ps)})
			continue
		}
		out.Table.Routes[i] = r
		if HasRuleFields(r) {
			out.RuleRoutes++
		}
	}
	return out, nil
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
	return f
}

// HasRuleFields reports whether a route carries any rule field (any field of
// protocol 0.3 on a route): the routes counted in RuleRoutes.
func HasRuleFields(r sdk.ProxyRoute) bool {
	return r.Exact || r.Rewrite != "" || r.Answer != nil || r.ResponseHeaders != nil ||
		len(r.NoDefaultHeaders) > 0 || r.AllowSet || len(r.Allow) > 0 || len(r.Deny) > 0
}

func hasAddressRule(r sdk.ProxyRoute) bool { return r.AllowSet || len(r.Allow) > 0 || len(r.Deny) > 0 }

// closed returns r without backends, daemon key and rule fields, but with its
// key (host, path, Exact) kept.
func closed(r sdk.ProxyRoute) sdk.ProxyRoute {
	r.Backends = []sdk.ProxyBackend{}
	r.ToDaemon = ""
	r.Rewrite, r.Answer, r.ResponseHeaders, r.NoDefaultHeaders = "", nil, nil, nil
	r.Allow, r.AllowSet, r.Deny = nil, false, nil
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
