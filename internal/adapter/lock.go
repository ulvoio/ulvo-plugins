package adapter

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

// Lock is what a proxy that declared the feature "lock" reads of a table
// (PROTOCOL.md 13.15): the source prefixes, and whether any host is marked.
type Lock struct {
	// Sources are the masked prefixes of the table's edge.sources, as given
	// (a mapped IPv4 prefix is turned into its IPv4 form).
	Sources []netip.Prefix
	// Marked is true when some host has a proxied value.
	Marked bool
}

// CheckLock applies the refusals of 13.15 to a table: more than
// [sdk.MaxSources] sources, a source that does not parse as a prefix, a
// proxied value outside "lock" and "open", a marked host with an edge peer or
// with a route that goes to the daemon (other than the notice of a host whose
// certificate is not ready), and a marked host in a table without
// the edge section. The error is the refusal of the whole table.
func CheckLock(t sdk.ProxyTable) (Lock, error) {
	var l Lock
	if t.Edge != nil {
		if len(t.Edge.Sources) > sdk.MaxSources {
			return Lock{}, fmt.Errorf("edge.sources has %d entries; at most %d", len(t.Edge.Sources), sdk.MaxSources)
		}
		for _, s := range t.Edge.Sources {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return Lock{}, fmt.Errorf("edge.sources: %q is not a prefix", s)
			}
			l.Sources = append(l.Sources, unmapPrefix(p.Masked()))
		}
	}
	marked := map[string]bool{}
	for _, h := range t.Hosts {
		switch h.Proxied {
		case "":
			continue
		case sdk.ProxiedLock, sdk.ProxiedOpen:
		default:
			return Lock{}, fmt.Errorf("host %q: proxied is neither %q nor %q", h.Host, sdk.ProxiedLock, sdk.ProxiedOpen)
		}
		if h.EdgePeer != "" {
			return Lock{}, fmt.Errorf("host %q: proxied with an edge_peer", h.Host)
		}
		if t.Edge == nil {
			return Lock{}, fmt.Errorf("host %q: proxied in a table without edge", h.Host)
		}
		marked[strings.ToLower(h.Host)] = true
		l.Marked = true
	}
	if l.Marked {
		for _, r := range t.Routes {
			if r.ToDaemon != "" && r.ToDaemon != sdk.DaemonNotice && marked[strings.ToLower(r.Host)] {
				return Lock{}, fmt.Errorf("host %q: proxied with a route to the daemon", r.Host)
			}
		}
	}
	return l, nil
}

// unmapPrefix turns a prefix of the IPv4-mapped block that is at least /96
// long into the IPv4 prefix, since the peer is unmapped before it is compared.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// Ranges is the form route.js reads: the address bytes, then the bit length.
func (l Lock) Ranges() [][]int {
	out := make([][]int, 0, len(l.Sources))
	for _, p := range l.Sources {
		b := p.Addr().AsSlice()
		r := make([]int, 0, len(b)+1)
		for _, x := range b {
			r = append(r, int(x))
		}
		out = append(out, append(r, p.Bits()))
	}
	return out
}

// Contains reports whether the peer, an IPv4-mapped one unmapped, is inside.
func (l Lock) Contains(peer netip.Addr) bool {
	peer = peer.Unmap()
	for _, p := range l.Sources {
		if p.Contains(peer) {
			return true
		}
	}
	return false
}
