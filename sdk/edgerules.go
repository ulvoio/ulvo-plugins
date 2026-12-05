package sdk

// The point "edge-rules" (round 14g): a field of edge/converge. The types are
// the same as the core's providerwire package.

// Limits of EdgeRequest.Rules.
const (
	MaxEdgeRules      = 64 // rules of one connection
	MaxEdgeRuleRanges = 32 // EdgeRule.Allow
	MaxEdgeRuleHosts  = 20 // EdgeRule.Hosts
)

// EdgeRule is one rule's allow list to copy to the edge. ID is stable for a
// rule; Project orders the turns when the provider's one rule is full; Path is
// a path of [A-Za-z0-9/._~-] (the plugin checks it again); Exact is the rule's
// match = "exact"; Allow are address prefixes.
type EdgeRule struct {
	ID      string   `json:"id"`
	Project string   `json:"project"`
	Hosts   []string `json:"hosts"`
	Path    string   `json:"path"`
	Exact   bool     `json:"exact,omitempty"`
	Allow   []string `json:"allow"`
}

// EdgeRuleAnswer is the state of one EdgeRule: RuleOn or RuleRefused, the
// reason in Error.
type EdgeRuleAnswer struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// The states of EdgeRuleAnswer.
const (
	RuleOn      = "on"
	RuleRefused = "refused"
)
