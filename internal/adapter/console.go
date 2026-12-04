package adapter

import (
	"fmt"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

// MaxAccessBytes is the longest Cf-Access-Jwt-Assertion value that is handed
// to the daemon (the daemon refuses a longer token as well).
const MaxAccessBytes = 8192

// IsConsoleRoute reports whether the route is the one daemon route the edge
// listener serves (feature "console", PROTOCOL.md 13.16): key "server", an
// exact host, served on TLS. Whether its host is an edge host is the table's
// business; the rule is the one place that says which key and shape pass.
func IsConsoleRoute(r sdk.ProxyRoute) bool {
	return r.ToDaemon == sdk.DaemonServer && !r.PlainOnly && r.Host != "" && !strings.HasPrefix(r.Host, "*")
}

// CheckConsole refuses a table that asks the edge listener for more than the
// one daemon route it may serve: a route of key "server" on an edge host that
// is plain_only or is not exact (a wildcard), or a second one on the same
// host. A daemon route of another key on an edge host is no refusal: the
// proxy answers 421 for it (the own domain has its ACME and notice routes).
func CheckConsole(t sdk.ProxyTable) error {
	if t.Edge == nil {
		return nil
	}
	edgeHost := map[string]bool{}
	for _, h := range t.Hosts {
		if h.EdgePeer != "" {
			edgeHost[strings.ToLower(h.Host)] = true
		}
	}
	seen := map[string]bool{}
	for _, r := range t.Routes {
		h := strings.ToLower(r.Host)
		if r.ToDaemon != sdk.DaemonServer || !edgeHost[h] {
			continue
		}
		if !IsConsoleRoute(r) {
			return fmt.Errorf("route %s: a daemon route on edge host %q must be exact and not plain_only", r.ID, r.Host)
		}
		if seen[h] {
			return fmt.Errorf("route %s: edge host %q has more than one route to the daemon's server", r.ID, r.Host)
		}
		seen[h] = true
	}
	return nil
}
