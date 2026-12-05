package sdk

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// DNSProvider implements the dns extension point (protocol section 7.2).
// Every method must be safe to repeat with the same operation id, must stop
// when ctx is done, and must not put secrets into error messages.
type DNSProvider interface {
	// Present creates the TXT record before it returns, and returns when the
	// value is visible to the plugin's resolver. It adds the value next to
	// other values of the same name and never replaces them. A name in no
	// zone of the account returns an *Error with CodeNotApplicable. The SDK
	// has checked the shape of c; the plugin still writes only names that
	// start with _acme-challenge. and values it made itself.
	Present(ctx context.Context, c DNSChallenge) error
	// Cleanup removes exactly this value. A value that is already gone is
	// success.
	Cleanup(ctx context.Context, c DNSChallenge) error
}

// CertificateProvider implements the certificates extension point (7.3).
type CertificateProvider interface {
	// Sign signs the request and returns the chain. CodeNotApplicable means
	// this provider does not issue for this host. The SDK has checked that
	// the request holds one certificate request for exactly r.Host.
	Sign(ctx context.Context, r SignRequest) (SignResponse, error)
}

// LineWriter writes the streamed output of an action. Each call is sent and
// flushed at once. It returns an error once the caller has gone away; the
// action should then stop.
type LineWriter interface {
	Line(text string) error
}

// Action implements one action of the manifest (section 7.1). Its context
// has a deadline of 600 seconds. Returning nil ends the stream with
// {"done": true}, returning an error with {"error": ...}.
type Action func(ctx context.Context, args Args, out LineWriter) error

// Plugin describes a plugin and holds its handlers. Fill in what the plugin
// does and pass it to Run. Nil handlers are optional.
type Plugin struct {
	// Name and Version must equal the manifest.
	Name    string
	Version string
	// Protocols lists the versions the plugin speaks. Default: the SDK's.
	Protocols []string
	// ExtensionPoints is sent in hello and must be a subset of the
	// manifest's. Default: "dns" and "certificates" when those providers are
	// set. List it explicitly when the plugin also publishes an
	// "ingress-policy" or "firewall-sources" (those have no hooks).
	ExtensionPoints []string
	// Features is sent in hello (proxy plugins, protocol 0.3): the Feature*
	// names the plugin implements. It must equal the manifest's.
	Features []string

	DNS          DNSProvider
	Certificates CertificateProvider
	// Proxy implements the proxy extension point (protocol 0.3).
	Proxy ProxyProvider
	// Edge implements the edge extension point (protocol 0.4).
	Edge EdgeProvider
	// Cache implements the point "cache" (round 14f, cache.go).
	Cache CacheProvider
	// Storage implements the point "storage" (round 14h, storage.go).
	Storage StorageProvider

	// ConfigChanged applies a configuration. The runtime calls it once with
	// the configuration of the hello answer before any hook is served, then
	// on every config-changed hook. An error from the first call ends Run;
	// from a later one it answers failed and the core restarts the plugin.
	ConfigChanged func(ctx context.Context, cfg Config, version int) error
	// Tick refreshes whatever the plugin publishes. Use ClientFrom(ctx).
	Tick func(ctx context.Context) error
	// Health returns nil while the plugin can work. Default: always healthy.
	Health func(ctx context.Context) error
	// Actions maps the action names of the manifest to their code. A name
	// matches [a-z][a-z0-9-]{0,30} and is not "help".
	Actions map[string]Action
}

var (
	namePattern   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	actionPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
)

// effective returns the plugin with defaults filled in. ExtensionPoints is
// never nil, so that hello sends [] and not null.
func (p Plugin) effective() Plugin {
	if len(p.Protocols) == 0 {
		p.Protocols = []string{ProtocolVersion}
	}
	if p.ExtensionPoints == nil {
		p.ExtensionPoints = []string{}
		if p.Proxy != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtProxy)
		}
		if p.Edge != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtEdge)
		}
		if p.DNS != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtDNS)
		}
		if p.Certificates != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtCertificates)
		}
		if p.Cache != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtCache)
		}
		if p.Storage != nil {
			p.ExtensionPoints = append(p.ExtensionPoints, ExtStorage)
		}
	}
	return p
}

var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// validate checks the plugin before anything is started.
func (p Plugin) validate() error {
	if !namePattern.MatchString(p.Name) {
		return fmt.Errorf("sdk: plugin name %q must match [a-z][a-z0-9-]{1,30}", p.Name)
	}
	if reservedNames[p.Name] {
		return fmt.Errorf("sdk: plugin name %q is an Ulvo command or a reserved word", p.Name)
	}
	if !semverPattern.MatchString(p.Version) {
		return fmt.Errorf("sdk: plugin version %q is not a semantic version", p.Version)
	}
	for _, ep := range p.ExtensionPoints {
		switch ep {
		case ExtDNS:
			if p.DNS == nil {
				return errors.New(`sdk: extension point "dns" is listed but DNS is not set`)
			}
		case ExtCertificates:
			if p.Certificates == nil {
				return errors.New(`sdk: extension point "certificates" is listed but Certificates is not set`)
			}
		case ExtProxy:
			if p.Proxy == nil {
				return errors.New(`sdk: extension point "proxy" is listed but Proxy is not set`)
			}
		case ExtEdge:
			if p.Edge == nil {
				return errors.New(`sdk: extension point "edge" is listed but Edge is not set`)
			}
		case ExtLogin, ExtEdgeRules: // fields of edge/converge
			if p.Edge == nil {
				return fmt.Errorf("sdk: extension point %q is listed but Edge is not set", ep)
			}
		case ExtCache:
			if p.Cache == nil {
				return errors.New(`sdk: extension point "cache" is listed but Cache is not set`)
			}
		case ExtStorage:
			if p.Storage == nil {
				return errors.New(`sdk: extension point "storage" is listed but Storage is not set`)
			}
		case ExtIngressPolicy, ExtFirewallSources: // publish-only: no hooks
		default:
			return fmt.Errorf("sdk: unknown extension point %q", ep)
		}
	}
	if p.DNS != nil && !slices.Contains(p.ExtensionPoints, ExtDNS) {
		return errors.New(`sdk: DNS is set but extension point "dns" is not listed`)
	}
	if p.Certificates != nil && !slices.Contains(p.ExtensionPoints, ExtCertificates) {
		return errors.New(`sdk: Certificates is set but extension point "certificates" is not listed`)
	}
	if p.Proxy != nil && !slices.Contains(p.ExtensionPoints, ExtProxy) {
		return errors.New(`sdk: Proxy is set but extension point "proxy" is not listed`)
	}
	if p.Edge != nil && !slices.Contains(p.ExtensionPoints, ExtEdge) {
		return errors.New(`sdk: Edge is set but extension point "edge" is not listed`)
	}
	if p.Cache != nil && !slices.Contains(p.ExtensionPoints, ExtCache) {
		return errors.New(`sdk: Cache is set but extension point "cache" is not listed`)
	}
	if p.Storage != nil && !slices.Contains(p.ExtensionPoints, ExtStorage) {
		return errors.New(`sdk: Storage is set but extension point "storage" is not listed`)
	}
	for name, fn := range p.Actions {
		if !actionPattern.MatchString(name) || name == "help" {
			return fmt.Errorf("sdk: invalid action name %q", name)
		}
		if fn == nil {
			return fmt.Errorf("sdk: action %q has no code", name)
		}
	}
	return nil
}
