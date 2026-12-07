package placeholder

import (
	"context"
	"errors"
	"net"
	"testing"
)

func lookupAs(addr string) func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(addr)}, nil }
}

func TestNamedHostMayResolveToAPrivateAddress(t *testing.T) {
	for _, addr := range []string{"10.1.2.3", "172.16.0.9", "172.31.255.1", "192.168.1.5", "fd12:3456::1", "::ffff:10.1.2.3"} {
		for _, host := range []string{"ghe.corp.example", "GHE.Corp.Example.", "ghe.corp.example."} {
			u := Upstream{PrivateHosts: []string{"ghe.corp.example"}, Lookup: lookupAs(addr)}
			if _, err := u.resolve(context.Background(), host); err != nil {
				t.Errorf("%s as %s: %v", host, addr, err)
			}
		}
	}
}

func TestPrivateAddressesStayRefusedUnlessTheHostIsNamed(t *testing.T) {
	for _, tc := range []struct {
		name, host, addr string
		named            []string
	}{
		{"unnamed host", "other.corp.example", "10.1.2.3", []string{"ghe.corp.example"}},
		{"no names at all", "ghe.corp.example", "10.1.2.3", nil},
		{"a suffix of a named host", "evil.ghe.corp.example", "10.1.2.3", []string{"ghe.corp.example"}},
		{"a wildcard is not a name", "ghe.corp.example", "10.1.2.3", []string{"*.corp.example"}},
		{"a named host on loopback", "ghe.corp.example", "127.0.0.1", []string{"ghe.corp.example"}},
		{"a named host on loopback v6", "ghe.corp.example", "::1", []string{"ghe.corp.example"}},
		{"a named host on link-local", "ghe.corp.example", "169.254.1.1", []string{"ghe.corp.example"}},
		{"a named host on link-local v6", "ghe.corp.example", "fe80::1", []string{"ghe.corp.example"}},
		{"a named host on the metadata address", "ghe.corp.example", "169.254.169.254", []string{"ghe.corp.example"}},
		{"a named host on the IPv6 metadata address", "ghe.corp.example", "fd00:ec2::254", []string{"ghe.corp.example"}},
		{"a named host on shared space", "ghe.corp.example", "100.64.0.1", []string{"ghe.corp.example"}},
		{"a named host on unspecified", "ghe.corp.example", "0.0.0.0", []string{"ghe.corp.example"}},
		{"a named host on multicast", "ghe.corp.example", "224.0.0.1", []string{"ghe.corp.example"}},
	} {
		u := Upstream{PrivateHosts: tc.named, Lookup: lookupAs(tc.addr)}
		if _, err := u.resolve(context.Background(), tc.host); !errors.Is(err, ErrForbiddenTarget) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
}

func TestOneRestrictedAnswerRefusesANamedHost(t *testing.T) {
	u := Upstream{PrivateHosts: []string{"ghe.corp.example"}, Lookup: func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.1.2.3"), net.ParseIP("127.0.0.1")}, nil
	}}
	if _, err := u.resolve(context.Background(), "ghe.corp.example"); !errors.Is(err, ErrForbiddenTarget) {
		t.Fatalf("got %v", err)
	}
}

func TestANamedHostDoesNotOpenALiteralAddress(t *testing.T) {
	u := Upstream{PrivateHosts: []string{"10.1.2.3"}}
	if _, err := u.resolve(context.Background(), "10.1.2.3"); !errors.Is(err, ErrForbiddenTarget) {
		t.Fatalf("got %v", err)
	}
}

func TestNamedHostIsDialedAtTheVettedAddressOnly(t *testing.T) {
	var lookups int
	u := Upstream{PrivateHosts: []string{"ghe.corp.example"}, Lookup: func(context.Context, string) ([]net.IP, error) {
		lookups++
		if lookups == 1 {
			return []net.IP{net.ParseIP("10.1.2.3")}, nil
		}
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}}
	ips, err := u.resolve(context.Background(), "ghe.corp.example")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("10.1.2.3")) || lookups != 1 {
		t.Fatalf("ips %v, lookups %d, err %v", ips, lookups, err)
	}
}

func TestTransitionAddressesAreCheckedAgainstTheirIPv4(t *testing.T) {
	for _, tc := range []struct {
		addr   string
		denied bool
	}{
		// NAT64 well-known prefix.
		{"64:ff9b::a00:1", true}, {"64:ff9b::a9fe:a9fe", true}, {"64:ff9b::7f00:1", true}, {"64:ff9b::808:808", false},
		// NAT64 local-use /48: the address sits around the u octet.
		{"64:ff9b:1:a00::1:0", true}, {"64:ff9b:1:7f00::1:0", true}, {"64:ff9b:1:808::808:0", false},
		// 6to4.
		{"2002:a00:1::", true}, {"2002:a9fe:a9fe::1", true}, {"2002:c0a8:101::1", true}, {"2002:808:808::1", false},
		// Teredo: the client address is stored inverted.
		{"2001:0:4136:e378:8000:63bf:f5ff:fffe", true}, {"2001:0:4136:e378:8000:63bf:80ff:fefe", true}, {"2001:0:4136:e378:8000:63bf:f7f7:f7f7", false},
		// Site-local and IPv4-compatible are refused outright.
		{"fec0::1", true}, {"::a00:1", true}, {"::808:808", true},
		// Ordinary public IPv6 stays reachable.
		{"2606:4700::1111", false},
		// Reserved IPv4 is refused; the benchmarking range, where fake-IP DNS
		// resolvers answer every name, stays reachable.
		{"192.0.0.1", true}, {"240.0.0.1", true}, {"198.18.0.10", false}, {"198.19.255.254", false},
	} {
		if got := deniedIP(net.ParseIP(tc.addr)); got != tc.denied {
			t.Errorf("%s: denied=%v, want %v", tc.addr, got, tc.denied)
		}
	}
}

func TestNamedHostNeverOpensMetadataRangesOrTransitionAddresses(t *testing.T) {
	for _, addr := range []string{"fd00:ec2::254", "fd00:ec2::1", "fd00:ec2:0:1::5", "fd20:ce::254", "fd20:ce:0:1::1", "2002:a00:1::", "64:ff9b::a00:1", "fec0::1"} {
		u := Upstream{PrivateHosts: []string{"ghe.corp.example"}, Lookup: lookupAs(addr)}
		if _, err := u.resolve(context.Background(), "ghe.corp.example"); !errors.Is(err, ErrForbiddenTarget) {
			t.Errorf("%s: got %v", addr, err)
		}
	}
	u := Upstream{PrivateHosts: []string{"ghe.corp.example"}, Lookup: lookupAs("fd12:3456::1")}
	if _, err := u.resolve(context.Background(), "ghe.corp.example"); err != nil {
		t.Errorf("an ordinary unique-local address: %v", err)
	}
}
