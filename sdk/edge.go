package sdk

import "context"

// The provider point "edge" (protocol 0.4, PROTOCOL.md section 18). The
// types are the same as the core's providerwire package: names and JSON tags
// must not drift.

const (
	// HookEdgeConverge is the hook of the point "edge".
	HookEdgeConverge = "/hook/v0/edge/converge" // POST
	// HookAction is the prefix of the action hook; the action's name follows
	// (section 7.1: "/hook/v0/action/NAME"), and the body repeats it.
	HookAction = "/hook/v0/action" // POST, NDJSON out

	MaxEdgeHosts = 2000
	// MaxText is the longest detail, error or action line, in bytes. The SDK
	// clips what a plugin writes; the core clips what it reads.
	MaxText = 300
	// MaxSetValue is the longest value of the `set` of an action's last line
	// (a list of zones needs more than MaxText); the whole line must fit 4 KiB.
	MaxSetValue = 3500
)

// Kinds of an EdgeAnswer. Each has one meaning for every answer a provider
// gives; Detail (or Error for refused) says in plain words which case it is
// (at most MaxText bytes).
//
//   - edge: the host is served through the edge.
//   - outside: the name is not carried by this connection: no zone of the
//     token holds it, something of that name exists that is not ours (a DNS
//     record or a route), or the connection's tunnel is off. The host is
//     answered as an ordinary host.
//   - refused: the provider will not serve the name until the user changes
//     something: the name is not valid or lies too deep under its zone, the
//     token lacks a permission, or the connection is not finished.
//   - pending: work is under way; the next converge tells.
//   - proxied: the provider made (or kept) a record that points at
//     EdgeRequest.Address and the provider's proxy carries the visitors. Error
//     is a fault the host is served with.
//   - direct: the same record, visitors reach the server itself (DNS only).
const (
	EdgeKindEdge    = "edge"
	EdgeKindOutside = "outside"
	EdgeKindPending = "pending"
	EdgeKindRefused = "refused"
	EdgeKindProxied = "proxied"
	EdgeKindDirect  = "direct"
)

// EdgeRequest is the body of edge/converge.
type EdgeRequest struct {
	ServerID string     `json:"server_id"`
	Hosts    []EdgeHost `json:"hosts"`             // the full desired state of THIS connection; may hold "*.name"
	Address  string     `json:"address,omitempty"` // the connection's public address; empty with the tunnel on
	// Console is set only for the default connection with the console on
	// (round 14d); its host is NOT in Hosts.
	Console *ConsoleWant `json:"console,omitempty"`
	// Rules are the allow lists to copy to the edge (round 14g,
	// edgerules.go), the full desired state of this connection; sent only to
	// a plugin with the point "edge-rules".
	Rules []EdgeRule `json:"rules,omitempty"`
}

// ConsoleWant is what the converge must prove before it routes the own domain.
type ConsoleWant struct {
	Host string `json:"host"`
	Team string `json:"team"` // <name>.cloudflareaccess.com
	Aud  string `json:"aud"`
}

// AccessKey is one public RSA key of Access, as in a JWK.
type AccessKey struct {
	Kid string `json:"kid"`
	N   string `json:"n"` // base64url
	E   string `json:"e"`
}

// ConsoleAnswer is the plugin's proof of the console.
type ConsoleAnswer struct {
	Kind   string      `json:"kind"` // edge, pending, refused
	Detail string      `json:"detail,omitempty"`
	Error  string      `json:"error,omitempty"`
	Keys   []AccessKey `json:"keys,omitempty"` // at most MaxAccessKeys
}

// Limits of round 14d; the core's providerwire has the same.
const (
	MaxAccessKeys  = 8
	MaxReveal      = 4
	MaxRevealBytes = 256
)

// EdgeHost is one name the provider is asked to bring to the edge.
type EdgeHost struct {
	Host        string `json:"host"`
	Project     string `json:"project"`
	Environment string `json:"environment"`
	// Keep marks a host whose TLS mode is not `auto`: the provider never makes
	// anything for it, and never deletes a record of its own that exists for
	// it (PROTOCOL.md 18.4). Optional and additive: protocol stays 0.4.
	Keep bool `json:"keep,omitempty"`
	// Login asks for a login in front of the host (round 14e, login.go); sent
	// only to a plugin with the point "login".
	Login *LoginWant `json:"login,omitempty"`
}

// EdgeResponse is the answer of edge/converge.
type EdgeResponse struct {
	Hosts []EdgeAnswer `json:"hosts"`
	// Sources are the provider's own address ranges (PROTOCOL.md 13.15): at
	// most MaxSources entries of at most 64 bytes. The core checks them.
	Sources []string `json:"sources,omitempty"`
	// Console answers EdgeRequest.Console; nil when none was asked.
	Console *ConsoleAnswer `json:"console,omitempty"`
	// Rules answers EdgeRequest.Rules (round 14g, edgerules.go).
	Rules []EdgeRuleAnswer `json:"rules,omitempty"`
}

// EdgeAnswer is the state of one host.
type EdgeAnswer struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"` // edge, outside, pending, refused, proxied, direct
	Detail string `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`
	// Login answers EdgeHost.Login (round 14e): LoginOn, LoginPending or
	// LoginRefused, the reason in Error. LoginHash is LoginHashOf of the list
	// the plugin READ BACK from the provider.
	Login     string `json:"login,omitempty"`
	LoginHash string `json:"login_hash,omitempty"`
}

// ActionRequest is the body of the action hook (section 7.1).
type ActionRequest struct {
	Action string `json:"action"` // connect, status, disconnect, or the manifest's name
	Args   Args   `json:"args,omitempty"`
}

// ActionLine is one line of the streamed answer of an action: one JSON object
// per line, and the last has Done or Error.
//
// Code is an addition to the core's type of the same name: the class of an
// Error line (an sdk Code). A receiver that does not know it ignores it.
type ActionLine struct {
	Line  string            `json:"line,omitempty"`
	Done  bool              `json:"done,omitempty"`
	Error string            `json:"error,omitempty"`
	Code  Code              `json:"code,omitempty"`
	Set   map[string]string `json:"set,omitempty"` // with Done only
	// Reveal is a secret the action shows once (round 14d), with Done only;
	// see RevealResult.
	Reveal map[string]string `json:"reveal,omitempty"`
}

// EdgeProvider implements the edge extension point (section 18). The plugin
// is one provider instance: one connection, its own container. ConvergeEdge
// is repeatable and must make the provider hold exactly the hosts of the
// request (and nothing else Ulvo made for this server id), and answer for
// every host it was asked and for no other. It must stop when ctx is done and
// must not put secrets into errors.
type EdgeProvider interface {
	ConvergeEdge(ctx context.Context, r EdgeRequest) (EdgeResponse, error)
}

// SetResult stores the map that the action's last line carries as "set"
// (protocol 0.4, section 18.3): the core keeps it for the keys the provider's
// table names as non-secret fields. Call it from an Action before returning
// nil; the last call wins. It returns an error when out is not the writer the
// SDK gave the action, or when the map is too large (at most 16 entries, a
// key of at most 64 bytes and a value of at most MaxSetValue bytes).
func SetResult(out LineWriter, set map[string]string) error {
	lw, ok := out.(*lineWriter)
	if !ok {
		return Errorf(CodeInvalid, "SetResult needs the LineWriter the SDK passed to the action")
	}
	if len(set) > maxSetEntries {
		return Errorf(CodeInvalid, "set has more than %d entries", maxSetEntries)
	}
	for k, v := range set {
		if k == "" || len(k) > maxSetKey || len(v) > MaxSetValue {
			return Errorf(CodeInvalid, "set key or value too long")
		}
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.set = make(map[string]string, len(set))
	for k, v := range set {
		lw.set[k] = v
	}
	return nil
}

// RevealResult stores the map that the action's last line carries as "reveal":
// a secret the action shows once (a new service token). The core hands it to
// the caller of that one request and keeps it nowhere. It is the twin of
// SetResult: the last call wins, and it fails when out is not the SDK's writer
// or the map has more than MaxReveal entries, or a key or value of more than
// MaxRevealBytes bytes. Unlike a "set" value, a revealed value is not
// redacted: it is the secret on purpose.
func RevealResult(out LineWriter, reveal map[string]string) error {
	lw, ok := out.(*lineWriter)
	if !ok {
		return Errorf(CodeInvalid, "RevealResult needs the LineWriter the SDK passed to the action")
	}
	if len(reveal) > MaxReveal {
		return Errorf(CodeInvalid, "reveal has more than %d entries", MaxReveal)
	}
	for k, v := range reveal {
		if k == "" || len(k) > MaxRevealBytes || len(v) > MaxRevealBytes {
			return Errorf(CodeInvalid, "reveal key or value too long")
		}
	}
	lw.mu.Lock()
	defer lw.mu.Unlock()
	lw.reveal = make(map[string]string, len(reveal))
	for k, v := range reveal {
		lw.reveal[k] = v
	}
	return nil
}

const (
	maxSetEntries = 16
	maxSetKey     = 64
)
