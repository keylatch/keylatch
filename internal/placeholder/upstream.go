package placeholder

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/registry"
)

// Upstream controls how the proxy reaches provider hosts. The zero value dials
// directly, resolves names itself and trusts the system roots; the fields exist
// so tests can stand local servers in for provider hosts.
type Upstream struct {
	// Roots replaces the system roots when verifying provider certificates.
	Roots *x509.CertPool
	// Dial replaces the guarded dialer. It receives the proxy address when the
	// session chains to an upstream proxy.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Lookup replaces name resolution.
	Lookup func(ctx context.Context, host string) ([]net.IP, error)
	// DialVetted replaces the connection to an address the guard has vetted
	// (it is called with that address, never a name); tests point it at a
	// local server while the resolution and checks run as in production.
	DialVetted func(ctx context.Context, network, addr string) (net.Conn, error)
	// PrivateHosts names hosts, exactly (case and a trailing dot aside, no
	// wildcards), that may resolve to a private (RFC 1918 or unique-local)
	// address. Only the operator's own configuration may fill it. Loopback,
	// link-local, metadata, shared, multicast and unspecified addresses stay
	// refused for them too.
	PrivateHosts []string
}

// ErrForbiddenTarget is what a dial through an Upstream returns, wrapped, for a
// destination that is not reachable from a session.
var ErrForbiddenTarget = errors.New("placeholder: destination is not reachable from a session")

var forbiddenNames = []string{"localhost", "ip6-localhost", "ip6-loopback", "metadata.google.internal", "metadata"}

func forbiddenName(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, n := range forbiddenNames {
		if host == n || strings.HasSuffix(host, "."+n) {
			return true
		}
	}
	return strings.HasSuffix(host, ".localhost")
}

// deniedIP reports whether ip is in a range sessions never reach: loopback,
// private, link-local, metadata, carrier-grade NAT, multicast and unspecified.
func deniedIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if inDenyRanges(ip) {
		return true
	}
	v4 := embeddedIPv4(ip)
	return v4 != nil && inDenyRanges(v4)
}

func inDenyRanges(ip net.IP) bool {
	for _, n := range registry.SSRFDenyRanges {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var (
	nat64WellKnown = mustCIDR("64:ff9b::/96")
	nat64Local     = mustCIDR("64:ff9b:1::/48")
	sixToFour      = mustCIDR("2002::/16")
	teredo         = mustCIDR("2001::/32")
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("placeholder: invalid range " + s)
	}
	return n
}

// embeddedIPv4 returns the IPv4 address an IPv6 transition address carries
// (NAT64, 6to4, Teredo's client), which is where a connection to it ends up.
// It is nil for any other address.
func embeddedIPv4(ip net.IP) net.IP {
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

// privateRanges are the ranges a named host may resolve into.
var privateRanges = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// metadataRanges are cloud metadata services inside the unique-local range:
// AWS (metadata, DNS and NTP) and GCE.
var metadataRanges = []*net.IPNet{mustCIDR("fd00:ec2::/32"), mustCIDR("fd20:ce::/32")}

// namedPrivate reports whether ip is a private address and host is one the
// operator named, so the address is not refused.
func (u Upstream) namedPrivate(host string, ip net.IP) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || net.ParseIP(host) != nil || !slices.ContainsFunc(u.PrivateHosts, func(h string) bool { return strings.EqualFold(strings.TrimSuffix(h, "."), host) }) || slices.ContainsFunc(metadataRanges, func(n *net.IPNet) bool { return n.Contains(ip) }) {
		return false
	}
	return slices.ContainsFunc(privateRanges, func(n *net.IPNet) bool { return n.Contains(ip) })
}

func (u Upstream) lookup(ctx context.Context, host string) ([]net.IP, error) {
	if u.Lookup != nil {
		return u.Lookup(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// resolve returns the addresses host may be dialed at, or an error when the
// name or any address it resolves to is forbidden. One lookup feeds the dial,
// so a name cannot answer differently between the check and the connection.
func (u Upstream) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if forbiddenName(host) {
		return nil, fmt.Errorf("%w: %s", ErrForbiddenTarget, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if deniedIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrForbiddenTarget, host)
		}
		return []net.IP{ip}, nil
	}
	ips, err := u.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("placeholder: %s did not resolve", host)
	}
	for _, ip := range ips {
		if deniedIP(ip) && !u.namedPrivate(host, ip) {
			return nil, fmt.Errorf("%w: %s resolves to a restricted address", ErrForbiddenTarget, host)
		}
	}
	return ips, nil
}

// DialContext connects the way a session's proxy does: through Dial when set,
// otherwise by resolving the name itself and refusing loopback, private,
// link-local and metadata addresses. Protocol adapters use it so they reach
// the same hosts and no others.
func (u Upstream) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if u.Dial != nil {
		return u.Dial(ctx, network, addr)
	}
	return u.guardedDial(ctx, network, addr)
}

func (u Upstream) guardedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := u.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	dial := d.DialContext
	if u.DialVetted != nil {
		dial = u.DialVetted
	}
	var lastErr error
	for _, ip := range ips {
		c, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// checkChained validates a destination whose resolution the upstream proxy
// performs: forbidden names and address literals are refused outright, and a
// name this host can resolve must not resolve into a restricted range. A name
// only the upstream proxy can resolve is left to it.
func (u Upstream) checkChained(ctx context.Context, host string) error {
	if forbiddenName(host) {
		return fmt.Errorf("%w: %s", ErrForbiddenTarget, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if deniedIP(ip) {
			return fmt.Errorf("%w: %s", ErrForbiddenTarget, host)
		}
		return nil
	}
	ips, err := u.lookup(ctx, host)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if deniedIP(ip) {
			return fmt.Errorf("%w: %s resolves to a restricted address", ErrForbiddenTarget, host)
		}
	}
	return nil
}

// parseChain validates the proxy URL a caller reports from its own
// environment. It returns nil when the caller reports none.
func parseChain(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("placeholder: upstream proxy %q is not a valid URL", raw)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("placeholder: upstream proxy scheme %q is not supported", u.Scheme)
	}
	return u, nil
}

// Transport is the HTTP transport for a listener that dials provider hosts
// directly, through the same guarded dial as a session. It does not follow
// redirects: a 3xx goes back to the caller.
func (u Upstream) Transport() *http.Transport { return u.transport(nil) }

func (u Upstream) transport(chain *url.URL) *http.Transport {
	t := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: u.Roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
	}
	switch {
	case chain != nil:
		t.Proxy = func(*http.Request) (*url.URL, error) { return chain, nil }
		if u.Dial != nil {
			t.DialContext = u.Dial
		}
	case u.Dial != nil:
		t.DialContext = u.Dial
	default:
		t.DialContext = u.guardedDial
	}
	return t
}
