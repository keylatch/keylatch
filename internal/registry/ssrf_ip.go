package registry

import (
	"net"
	"slices"
)

var (
	nat64WellKnown = mustCIDR("64:ff9b::/96")
	nat64Local     = mustCIDR("64:ff9b:1::/48")
	sixToFour      = mustCIDR("2002::/16")
	teredo         = mustCIDR("2001::/32")
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("registry: invalid range " + s)
	}
	return n
}

// EmbeddedIPv4 returns the IPv4 address an IPv6 transition address carries
// (NAT64, 6to4, Teredo's client), which is where a connection to it ends up.
// It is nil for any other address.
func EmbeddedIPv4(ip net.IP) net.IP {
	if len(ip) != net.IPv6len {
		return nil
	}
	switch {
	case nat64WellKnown.Contains(ip):
		return slices.Clone(ip[12:16])
	case nat64Local.Contains(ip): // RFC 6052 /48: the address skips the u octet
		return net.IP{ip[6], ip[7], ip[9], ip[10]}
	case sixToFour.Contains(ip):
		return slices.Clone(ip[2:6])
	case teredo.Contains(ip): // the client address is stored inverted
		return net.IP{^ip[12], ^ip[13], ^ip[14], ^ip[15]}
	}
	return nil
}

// DenyRangeContaining returns the first of ranges that holds ip, or the
// IPv4 address ip embeds; nil when none does. Every SSRF check goes through it
// so the gateway and the placeholder proxy refuse the same addresses.
func DenyRangeContaining(ranges []*net.IPNet, ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range ranges {
		if n.Contains(ip) {
			return n
		}
	}
	if v4 := EmbeddedIPv4(ip); v4 != nil {
		for _, n := range ranges {
			if n.Contains(v4) {
				return n
			}
		}
	}
	return nil
}
