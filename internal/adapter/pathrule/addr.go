package pathrule

import (
	"errors"
	"net/netip"
	"strings"
)

// ParseRange parses an address or a range ("203.0.113.0/24", "2001:db8::/32",
// "198.51.100.7") into its stored form: masked (host bits cleared), an
// IPv4-mapped IPv6 value unmapped, and no zone. An address is a range of one.
func ParseRange(s string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, errors.New("an address or a range is required")
	}
	if strings.Contains(s, "%") {
		return netip.Prefix{}, errors.New("an address with a zone is not allowed")
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, errors.New("not an address or a range such as 203.0.113.0/24")
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, errors.New("not an address or a range such as 203.0.113.0/24")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, errors.New("an IPv4-mapped range must be /96 or longer; write the IPv4 range")
		}
		a, bits = a.Unmap(), bits-96
	}
	return netip.PrefixFrom(a, bits).Masked(), nil
}

// ParseRanges parses a list with [ParseRange].
func ParseRanges(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := ParseRange(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Peer is the address a rule is checked against: the socket's peer, without a
// zone, an IPv4-mapped address unmapped.
func Peer(a netip.Addr) netip.Addr {
	return a.WithZone("").Unmap()
}

// Allowed reports whether the peer may pass. A peer in any deny range does
// not; deny wins over allow. With no allow range everyone else passes, whether
// allowSet is false (no list) or true (the empty list, which ends an inherited
// one); otherwise the peer must be in an allow range. The ranges are in stored
// form and the peer went through [Peer]. allowSet is kept in the signature so
// that a caller states what it holds; the empty list and no list pass alike.
func Allowed(allowSet bool, allow, deny []netip.Prefix, peer netip.Addr) bool {
	_ = allowSet
	for _, p := range deny {
		if p.Contains(peer) {
			return false
		}
	}
	if len(allow) == 0 { // not set, or set and empty: everyone
		return true
	}
	for _, p := range allow {
		if p.Contains(peer) {
			return true
		}
	}
	return false
}
