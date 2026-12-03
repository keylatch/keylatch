package registry

import (
	"net"
	"testing"
)

func TestSSRFDenyRangesCoverSiteLocalAndIPv4Compatible(t *testing.T) {
	denied := func(s string) bool {
		ip := net.ParseIP(s)
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		for _, n := range SSRFDenyRanges {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, s := range []string{"fec0::1", "feff::1", "::a00:1", "::808:808", "::"} {
		if !denied(s) {
			t.Errorf("%s is not denied", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8"} {
		if denied(s) {
			t.Errorf("%s is denied", s)
		}
	}
}
