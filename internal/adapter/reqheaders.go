package adapter

import (
	"fmt"
	"strings"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// The request header slot table (round 15f-2, design section 7). njs cannot
// write r.headersIn and proxy_set_header takes no variable as a NAME, so both
// proxies get one fixed line per name of the closed list, written once in the
// generated configuration; a rule supplies values only. The table is made at
// start from pathrule.RequestHeaderNames: the order of that list is the slot
// number, so a name added there is a new slot in both configurations.
//
// Slot numbers are 0-based and stable for a build: the nginx variable is
// "$rq_<n>", HAProxy's are "txn.rq<n>" (value) and "txn.rd<n>" (remove).

// ReqHeaderSlot is one name of the closed list with the names both
// configurations use for it.
type ReqHeaderSlot struct {
	Index         int
	Name          string // canonical: "X-Forwarded-Prefix"
	Lower         string // "x-forwarded-prefix"
	NginxIn       string // the nginx variable of the visitor's value: "$http_x_forwarded_prefix"
	NginxVar      string // the slot's variable: "$rq_0"
	HapValueVar   string // "txn.rq0": set when the rule sets a value
	HapRemoveVar  string // "txn.rd0": set when the header is removed
	RemoveOnly    bool   // a rule may remove it but not set it
	PassByDefault bool   // a rule that says nothing leaves the visitor's value (else it is removed)
}

// ReqHeaderSlots is the table, in the order of pathrule.RequestHeaderNames.
var ReqHeaderSlots = makeReqHeaderSlots()

func makeReqHeaderSlots() []ReqHeaderSlot {
	out := make([]ReqHeaderSlot, len(pathrule.RequestHeaderNames))
	for i, n := range pathrule.RequestHeaderNames {
		lower := strings.ToLower(n.Name)
		out[i] = ReqHeaderSlot{
			Index: i, Name: n.Name, Lower: lower,
			NginxIn:       "$http_" + strings.ReplaceAll(lower, "-", "_"),
			NginxVar:      fmt.Sprintf("$rq_%d", i),
			HapValueVar:   fmt.Sprintf("txn.rq%d", i),
			HapRemoveVar:  fmt.Sprintf("txn.rd%d", i),
			RemoveOnly:    n.Mode == pathrule.RemoveOnly,
			PassByDefault: n.Default == pathrule.DefaultPass,
		}
	}
	return out
}

// ReqHeaderSlotFor returns the slot of a header name (any case).
func ReqHeaderSlotFor(name string) (ReqHeaderSlot, bool) {
	for _, s := range ReqHeaderSlots {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return ReqHeaderSlot{}, false
}

// ReqAction is what happens to one slot's header on a request.
type ReqAction int

const (
	ReqPass   ReqAction = iota // the visitor's header goes on as it is
	ReqSet                     // the visitor's values are replaced by Value
	ReqRemove                  // the header is removed
)

// ReqHeaderChange is the resolved change of one slot.
type ReqHeaderChange struct {
	Slot   ReqHeaderSlot
	Action ReqAction
	Value  string // ReqSet only
}

// ReqHeaderPlan resolves a route's request header changes (nil: none) into one
// change per slot, in slot order: a named `set` is ReqSet, a named `remove` is
// ReqRemove, every other slot is what its default says (an untrusted name is
// removed, the others pass). Names not on the list never reach it (the check of
// the fields refuses them); they are ignored here.
func ReqHeaderPlan(h *sdk.ProxyReqHeaders) []ReqHeaderChange {
	out := make([]ReqHeaderChange, len(ReqHeaderSlots))
	for i, s := range ReqHeaderSlots {
		out[i] = ReqHeaderChange{Slot: s, Action: ReqRemove}
		if s.PassByDefault {
			out[i].Action = ReqPass
		}
	}
	if h == nil {
		return out
	}
	for _, kv := range h.Set {
		if s, ok := ReqHeaderSlotFor(kv[0]); ok && !s.RemoveOnly {
			out[s.Index].Action, out[s.Index].Value = ReqSet, kv[1]
		}
	}
	for _, n := range h.Remove {
		if s, ok := ReqHeaderSlotFor(n); ok {
			out[s.Index].Action, out[s.Index].Value = ReqRemove, ""
		}
	}
	return out
}

// NginxReqHeaderVars returns the `js_var` lines for the http block: one per
// slot, "js_var $rq_<n> $http_<name>;" for a name that passes by default and
// "js_var $rq_<n>;" for one that is removed by default (an empty value drops
// the header, so decide writes the value or "").
func NginxReqHeaderVars() string {
	var b strings.Builder
	for _, s := range ReqHeaderSlots {
		if s.PassByDefault {
			fmt.Fprintf(&b, "js_var %s %s;\n", s.NginxVar, s.NginxIn)
		} else {
			fmt.Fprintf(&b, "js_var %s;\n", s.NginxVar)
		}
	}
	return b.String()
}

// NginxReqHeaderLines returns the `proxy_set_header` lines of proxyCommon: one
// per slot.
func NginxReqHeaderLines() string {
	var b strings.Builder
	for _, s := range ReqHeaderSlots {
		fmt.Fprintf(&b, "proxy_set_header %s %s;\n", s.Name, s.NginxVar)
	}
	return b.String()
}

// HaproxyReqHeaderLines returns the fixed `http-request` lines of a backend
// section, after the strip of the untrusted headers: Lua unpacks the route's
// record into txn.rq<n> (a value to set) and txn.rd<n> (remove) and these
// lines apply them.
func HaproxyReqHeaderLines() string {
	var b strings.Builder
	for _, s := range ReqHeaderSlots {
		fmt.Fprintf(&b, "http-request set-header %s %%[var(%s)] if { var(%s) -m found }\n", s.Name, s.HapValueVar, s.HapValueVar)
		fmt.Fprintf(&b, "http-request del-header %s if { var(%s) -m found }\n", s.Name, s.HapRemoveVar)
	}
	return b.String()
}
