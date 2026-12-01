// Package sdk is the Podos plugin SDK for protocol 0.1: the wire types, a
// client for the plugin API on core.sock, and a small runtime (Run) that
// serves the hooks on plugin.sock. The specification is PROTOCOL.md.
//
// A plugin fills in a Plugin value and calls Run (or Main). Everything else
// (sockets, hello, limits, request ids, shutdown) is done here.
package sdk

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// ProtocolVersion is the protocol version this SDK speaks.
const ProtocolVersion = "0.1"

// Wire constants (protocol section 3).
const (
	HeaderRequestID = "Podos-Request-Id"
	// MaxBodyBytes is the largest body in either direction.
	MaxBodyBytes = 1 << 20
	// PluginAPIPrefix and HookPrefix are the path prefixes; the 0 is the
	// protocol major.
	PluginAPIPrefix = "/plugin/v0"
	HookPrefix      = "/hook/v0"
	// EnvPluginDir names the variable that holds the socket directory.
	EnvPluginDir = "PODOS_PLUGIN_DIR"
	CoreSocket   = "core.sock"
	PluginSocket = "plugin.sock"
)

// Extension points (section 7) and capabilities (section 8).
const (
	ExtDNS             = "dns"
	ExtCertificates    = "certificates"
	ExtIngressPolicy   = "ingress-policy"
	ExtFirewallSources = "firewall-sources"

	CapDNS             = "dns"
	CapCertificates    = "certificates"
	CapIngressPolicy   = "ingress-policy"
	CapFirewallSources = "firewall-sources"
	CapDomainsRead     = "domains-read"
)

// Plugin health states for PUT /status (section 6.2).
const (
	StateOK       = "ok"
	StateDegraded = "degraded"
	StateFailing  = "failing"
)

// MaxStatusMessage is the longest status message in characters.
const MaxStatusMessage = 200

// HelloRequest is the body of POST /hello (section 4).
type HelloRequest struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Protocols       []string `json:"protocols"`
	ExtensionPoints []string `json:"extension_points"`
	// Features names what a proxy plugin implements beyond the base (protocol
	// 0.3; the Feature* constants). At most 32 names of at most 32 bytes.
	Features []string `json:"features,omitempty"`
}

// HelloResponse is the answer of POST /hello. Config prints without its
// secret values (see Config); the JSON form is the wire form and does hold
// them, so never marshal a HelloResponse into a log.
type HelloResponse struct {
	Protocol      string     `json:"protocol"`
	Capabilities  []string   `json:"capabilities"`
	Config        Config     `json:"config"`
	SecretFields  []string   `json:"secret_fields"`
	ConfigVersion int        `json:"config_version"`
	Server        ServerInfo `json:"server"`
}

// UnmarshalJSON decodes the answer and marks the secret fields of Config.
func (r *HelloResponse) UnmarshalJSON(b []byte) error {
	type plain HelloResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = HelloResponse(p)
	r.Config = r.Config.withSecrets(r.SecretFields)
	return nil
}

// LogValue keeps secret values out of structured logs.
func (r HelloResponse) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("protocol", r.Protocol),
		slog.Any("capabilities", r.Capabilities),
		slog.String("config", r.Config.String()),
		slog.Int("config_version", r.ConfigVersion),
		slog.Any("server", r.Server),
	)
}

// ServerInfo is the "server" object of the hello answer.
type ServerInfo struct {
	PodosVersion string `json:"podos_version"`
	TickSeconds  int    `json:"tick_seconds"`
}

// ConfigResponse is the answer of GET /config and the body of the
// config-changed hook.
type ConfigResponse struct {
	Config        Config   `json:"config"`
	SecretFields  []string `json:"secret_fields"`
	ConfigVersion int      `json:"config_version"`
}

// UnmarshalJSON decodes the object and marks the secret fields of Config.
func (r *ConfigResponse) UnmarshalJSON(b []byte) error {
	type plain ConfigResponse
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = ConfigResponse(p)
	r.Config = r.Config.withSecrets(r.SecretFields)
	return nil
}

// LogValue keeps secret values out of structured logs.
func (r ConfigResponse) LogValue() slog.Value {
	return slog.GroupValue(slog.String("config", r.Config.String()), slog.Int("config_version", r.ConfigVersion))
}

// Status is the body of PUT /status.
type Status struct {
	State   string `json:"state"`
	Message string `json:"message"`
}

// Domain is one entry of GET /domains (section 6.3).
type Domain struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Environment string `json:"environment"`
	TLS         string `json:"tls"`
}

// DomainsResponse is the answer of GET /domains.
type DomainsResponse struct {
	Domains []Domain `json:"domains"`
}

// IngressPolicy is the body of PUT /ingress-policy (section 6.4).
//
// A nil AllowedSources leaves the field out. A non-nil empty slice is sent as
// [] so that the core answers invalid, instead of the restriction silently
// disappearing.
type IngressPolicy struct {
	AllowedSources       []string `json:"allowed_sources,omitempty"`
	VisitorAddressHeader string   `json:"visitor_address_header,omitempty"`
	ClientCAPEM          string   `json:"client_ca_pem,omitempty"`
	ValidSeconds         int      `json:"valid_seconds"`
}

// MarshalJSON keeps an empty, non-nil AllowedSources visible on the wire.
func (p IngressPolicy) MarshalJSON() ([]byte, error) {
	type plain IngressPolicy
	if p.AllowedSources != nil && len(p.AllowedSources) == 0 {
		return json.Marshal(struct {
			plain
			AllowedSources []string `json:"allowed_sources"`
		}{plain: plain(p), AllowedSources: []string{}})
	}
	return json.Marshal(plain(p))
}

// ClientCertificateRequest is the body of POST /client-certificates (6.5).
type ClientCertificateRequest struct {
	CommonName   string `json:"common_name"`
	ValidSeconds int    `json:"valid_seconds"`
}

// ClientCertificate is the answer of POST /client-certificates. PrivateKeyPEM
// is a secret: do not log it.
type ClientCertificate struct {
	CertificatePEM string    `json:"certificate_pem"`
	PrivateKeyPEM  string    `json:"private_key_pem"`
	CAPEM          string    `json:"ca_pem"`
	NotAfter       time.Time `json:"not_after"`
}

// FirewallSources is the body of PUT /firewall-sources/NAME (section 6.7).
type FirewallSources struct {
	CIDRs        []string `json:"cidrs"`
	ValidSeconds int      `json:"valid_seconds"`
}

// stateKeys is the answer of GET /state (section 6.6).
type stateKeys struct {
	Keys []string `json:"keys"`
}

// DNSChallenge is the body of the dns/present and dns/cleanup hooks (7.2).
type DNSChallenge struct {
	OperationID string `json:"operation_id"`
	FQDN        string `json:"fqdn"`
	Value       string `json:"value"`
}

// Record is one record Podos wants at the provider (dns/converge request).
type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ConvergeRequest is the body of the dns/converge hook.
type ConvergeRequest struct {
	OperationID string   `json:"operation_id"`
	Records     []Record `json:"records"`
}

// Record states of the dns/converge answer.
const (
	RecordOK            = "ok"
	RecordConflict      = "conflict"
	RecordNotApplicable = "not_applicable"
	RecordFailed        = "failed"
)

// RecordResult is one entry of the dns/converge answer.
type RecordResult struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	State   string `json:"state"`
	Proxied bool   `json:"proxied,omitempty"`
	Message string `json:"message,omitempty"`
}

// ConvergeResponse is the answer of the dns/converge hook.
type ConvergeResponse struct {
	Records []RecordResult `json:"records"`
}

// SignRequest is the body of the certificates/sign hook (section 7.3).
type SignRequest struct {
	OperationID string   `json:"operation_id"`
	Domains     []string `json:"domains"`
	CSRPEM      string   `json:"csr_pem"`
}

// SignResponse is the answer of the certificates/sign hook.
type SignResponse struct {
	ChainPEM        string    `json:"chain_pem"`
	NotAfter        time.Time `json:"not_after"`
	PubliclyTrusted bool      `json:"publicly_trusted"`
}

// MarshalJSON writes NotAfter in UTC, as the protocol requires.
func (r SignResponse) MarshalJSON() ([]byte, error) {
	type plain SignResponse
	r.NotAfter = r.NotAfter.UTC()
	return json.Marshal(plain(r))
}

// Args are the arguments of an action. The CLI sends key=value pairs, so the
// values are text; numbers and booleans in the JSON are accepted and kept as
// their text.
type Args map[string]string

// UnmarshalJSON accepts string, number and boolean values.
func (a *Args) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := make(Args, len(raw))
	for k, v := range raw {
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			out[k] = s
			continue
		}
		var x any
		if err := json.Unmarshal(v, &x); err != nil {
			return err
		}
		switch x.(type) {
		case bool, float64:
			out[k] = string(v)
		default:
			return fmt.Errorf("argument %q must be a string, number or boolean", k)
		}
	}
	*a = out
	return nil
}

// ActionRequest is the body of the action hook (section 7.1).
type ActionRequest struct {
	Args Args `json:"args"`
}

// actionLine is the last line of the streamed answer of an action:
// {"done": true} or {"error": ...}.
type actionLine struct {
	Done  bool   `json:"done,omitempty"`
	Error *Error `json:"error,omitempty"`
}
