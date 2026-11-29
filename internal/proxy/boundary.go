package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/registry"
)

// The credential boundary of the proxy: where an injected credential may go.
//
//   - Only to a host and port the profile lists. An entry without a port
//     admits the scheme's default port (443 for a tunnel, 80 for plain HTTP),
//     nothing else.
//   - Only over TLS, unless the destination is a loopback address the profile
//     names: a credential never crosses the network in cleartext.
//   - Only to an address the proxy resolved and checked itself, dialled by
//     that address, so a rebinding DNS answer cannot move a request to a
//     private, link-local or metadata address after the check.
//   - Never along a redirect: a 3xx goes back to the caller, whose next
//     request enters the proxy and is checked like any other.
//   - Inside a tunnel, only for requests whose authority (Host and TLS SNI)
//     is the tunnel's own.

const (
	defaultTLSPort  = "443"
	defaultHTTPPort = "80"
	dialTimeout     = 15 * time.Second
)

// errDestinationRefused is returned by the guarded dialer.
var errDestinationRefused = errors.New("proxy: destination refused")

// splitAuthority splits host[:port] into a normalized host (lower case, no
// trailing dot, no brackets) and a port, using def when there is none.
func splitAuthority(authority, def string) (string, string) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host, port = authority, def
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if port == "" {
		port = def
	}
	return host, port
}

// joinAuthority is host[:port], leaving out the scheme's default port so the
// upstream sees the Host a direct client would send.
func joinAuthority(host, port, def string) string {
	if port == def {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

// destinationAllowed reports whether the profile lists host on port.
func (s *Server) destinationAllowed(host, port, defPort string) bool {
	for _, entry := range s.Profile.Hosts {
		eh, ep := splitAuthority(entry, defPort)
		if eh == host && ep == port {
			return true
		}
	}
	return false
}

// namedLiteral reports whether the profile names addr itself, as an IP
// literal, or as "localhost" for a loopback address. A private or loopback
// destination is reachable only when the operator names it this way.
func (s *Server) namedLiteral(addr netip.Addr) bool {
	if s.Profile.SSRF.DenyPrivateRanges {
		return false
	}
	for _, entry := range s.Profile.Hosts {
		eh, _ := splitAuthority(entry, "")
		if eh == "localhost" && addr.IsLoopback() {
			return true
		}
		if a, err := netip.ParseAddr(eh); err == nil && a.Unmap() == addr.Unmap() {
			return true
		}
	}
	return false
}

// deniedAddr reports whether addr is in a range a credential must not reach
// unless the profile names it.
func deniedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	ip := net.IP(addr.AsSlice())
	for _, network := range registry.SSRFDenyRanges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isLoopbackDestination reports whether host is loopback by name or literal.
func isLoopbackDestination(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// cleartextAllowed reports whether a credential may be sent to host over
// plain HTTP: only to a loopback destination the profile names.
func (s *Server) cleartextAllowed(host string) bool {
	if !isLoopbackDestination(host) {
		return false
	}
	if host == "localhost" {
		return s.namedLiteral(netip.MustParseAddr("127.0.0.1"))
	}
	a, _ := netip.ParseAddr(host)
	return s.namedLiteral(a)
}

// resolveVetted resolves host and returns the addresses the proxy may dial,
// refusing the whole name when any answer is in a denied range the profile
// does not name: one bad answer means the name cannot be trusted.
func (s *Server) resolveVetted(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		lookup := s.lookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		addrs, err = lookup(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot resolve %q", errDestinationRefused, host)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %q has no address", errDestinationRefused, host)
	}
	for _, a := range addrs {
		if deniedAddr(a) && !s.namedLiteral(a) {
			return nil, fmt.Errorf("%w: %q resolves to a private, loopback or link-local address", errDestinationRefused, host)
		}
	}
	return addrs, nil
}

// guardedDial dials host:port by an address resolveVetted approved, after
// checking that the profile lists the destination. Every upstream
// connection the proxy opens goes through it.
func (s *Server) guardedDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port := splitAuthority(address, defaultTLSPort)
	if !s.destinationAllowed(host, port, defaultTLSPort) && !s.destinationAllowed(host, port, defaultHTTPPort) {
		return nil, fmt.Errorf("%w: %s is not in the profile", errDestinationRefused, address)
	}
	addrs, err := s.resolveVetted(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout}
	var lastErr error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// pathWithin reports whether the request path p falls under the route
// prefix. p must already be clean: dot segments, doubled slashes and
// encoded separators are refused so an upstream that normalizes the path
// cannot be steered outside the route.
func pathWithin(p, rawPath, prefix string) bool {
	if !cleanRequestPath(p, rawPath) {
		return false
	}
	if prefix == "" || prefix == "/" || p == prefix {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(p, prefix)
	}
	return strings.HasPrefix(p, prefix+"/")
}

func cleanRequestPath(p, rawPath string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") || strings.Contains(lowerRaw, "%2e") {
		return false
	}
	if strings.Contains(p, "\\") {
		return false
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	return clean == p
}
