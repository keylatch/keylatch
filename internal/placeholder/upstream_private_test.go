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
