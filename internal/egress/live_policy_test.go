package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeAuthority(t *testing.T) {
	ok := []struct{ in, host, port string }{
		{"example.com", "example.com", "443"},
		{"Example.COM:443", "example.com", "443"},
		{"example.com.", "example.com", "443"},
		{"example.com.:8443", "example.com", "8443"},
		{"example.com:0443", "example.com", "443"},
		{"example.com:", "example.com", "443"},
		{"bücher.example:443", "xn--bcher-kva.example", "443"},
		{"XN--BCHER-KVA.example", "xn--bcher-kva.example", "443"},
		{"[::1]:443", "::1", "443"},
		{"[::1]", "::1", "443"},
		{"[::1]:", "::1", "443"},
		{"[2001:DB8::1]:08080", "2001:db8::1", "8080"},
		{"10.0.0.1:80", "10.0.0.1", "80"},
		{" example.com:65535 ", "example.com", "65535"},
	}
	for _, c := range ok {
		h, p, err := NormalizeAuthority(c.in)
		require.NoError(t, err, c.in)
		assert.Equal(t, c.host, h, c.in)
		assert.Equal(t, c.port, p, c.in)
	}
	for _, in := range []string{
		"", ":443", ".", "example.com:0", "example.com:65536", "example.com:-1", "example.com:+80",
		"example.com:80a", "example.com:123456", "::1", "[::1", "[::1]x", "[fe80::1%eth0]:443",
		"a b.example", "*.example.com", "exa_mple.com", "example.com/path", "user@example.com", "ex\x00ample.com",
		"xn--a.example",
	} {
		_, _, err := NormalizeAuthority(in)
		assert.Error(t, err, "%q", in)
	}
}

func TestAllowedUsesNormalisedAuthority(t *testing.T) {
	p, _, _ := newProxy(t, Policy{Allow: []string{"api.example.com", "xn--bcher-kva.example:8443", "*.cdn.example.com"}})
	assert.True(t, p.Allowed("API.example.com.", "0443"))
	assert.True(t, p.Allowed("api.example.com", "443"))
	assert.False(t, p.Allowed("api.example.com", "444"))
	assert.False(t, p.Allowed("api.example.com", "99999"))
	assert.True(t, p.Allowed("bücher.example", "8443"))
	assert.True(t, p.Allowed("a.cdn.example.com", "443"))
	assert.False(t, p.Allowed("", "443"))
	assert.False(t, p.Allowed("exa mple.com", "443"))
}

func TestSetPolicySwitchesDecisions(t *testing.T) {
	p, _, d := newProxy(t, Policy{Allow: []string{"api.example.com"}})
	assert.True(t, p.Allowed("api.example.com", "443"))
	p.SetPolicy(Policy{Allow: []string{"other.example.com"}})
	assert.False(t, p.Allowed("api.example.com", "443"))
	assert.True(t, p.Allowed("other.example.com", "443"))
	_, err := p.DialContext(context.Background(), "tcp", "api.example.com:443")
	require.ErrorIs(t, err, errDenied)
	assert.Equal(t, []string{"api.example.com:not_allowed"}, d.all())
}

func TestSetPolicyBeforeFirstUseAndPrivateRanges(t *testing.T) {
	up := &upstream{greet: "echo:"}
	p := &Proxy{Resolver: fakeResolver{"intranet.example": {netip.MustParseAddr("10.1.2.3")}}, Dial: up.dial}
	p.SetPolicy(Policy{Allow: []string{"intranet.example"}, AllowPrivate: []string{"10.1.0.0/16"}})
	c, err := p.DialContext(context.Background(), "tcp", "intranet.example:443")
	require.NoError(t, err)
	_ = c.Close()
	p.SetPolicy(Policy{Allow: []string{"intranet.example"}})
	_, err = p.DialContext(context.Background(), "tcp", "intranet.example:443")
	assert.ErrorIs(t, err, errDenied, "private allowance is part of the swapped policy")
}

func TestSetPolicyConcurrentWithDecisions(t *testing.T) {
	p, _, _ := newProxy(t, Policy{Allow: []string{"api.example.com"}})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				p.Allowed("api.example.com", "443")
				p.Check(context.Background(), "mixed.example.com", "443", true)
				if c, err := p.DialContext(context.Background(), "tcp", "api.example.com:443"); err == nil {
					_ = c.Close()
				}
			}
		}()
	}
	for i := range 200 {
		if i%2 == 0 {
			p.SetPolicy(Policy{Allow: []string{"api.example.com", "mixed.example.com"}})
		} else {
			p.SetPolicy(Policy{Allow: []string{"other.example.com"}, AllowPrivate: []string{"10.0.0.0/8"}})
		}
	}
	close(stop)
	wg.Wait()
}

func TestCheck(t *testing.T) {
	p, up, d := newProxy(t, Policy{Allow: []string{"api.example.com", "rebind.example.com", "mixed.example.com", "nx.example.com", "93.184.216.34", "v4mapped.example"}})
	ctx := context.Background()

	r := p.Check(ctx, "api.example.com", "443", false)
	assert.True(t, r.Allowed)
	assert.Empty(t, r.Reason)
	assert.Empty(t, r.Addresses)

	r = p.Check(ctx, "api.example.com", "443", true)
	assert.True(t, r.Allowed)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, r.Addresses)
	assert.Empty(t, r.Blocked)

	r = p.Check(ctx, "rebind.example.com", "443", true)
	assert.False(t, r.Allowed)
	assert.Equal(t, "blocked_range", r.Reason)
	assert.Equal(t, r.Addresses, r.Blocked)

	r = p.Check(ctx, "mixed.example.com", "443", true)
	assert.True(t, r.Allowed, "one public address is enough to dial")
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.5")}, r.Blocked)
	assert.Len(t, r.Addresses, 2)

	assert.Equal(t, "blocked_range", p.Check(ctx, "v4mapped.example", "443", true).Reason)
	assert.Equal(t, CheckResult{Reason: "resolve_failed"}, p.Check(ctx, "nx.example.com", "443", true))

	assert.Equal(t, "not_allowed", p.Check(ctx, "evil.example.com", "443", true).Reason)
	assert.Equal(t, "not_allowed", p.Check(ctx, "api.example.com", "8443", false).Reason)
	assert.Equal(t, "ip_literal", p.Check(ctx, "10.0.0.1", "443", false).Reason)
	assert.True(t, p.Check(ctx, "93.184.216.34", "443", true).Allowed)
	assert.Equal(t, "bad_host", p.Check(ctx, "exa mple.com", "443", false).Reason)
	assert.Equal(t, "bad_host", p.Check(ctx, "api.example.com", "70000", false).Reason)

	assert.Empty(t, d.all(), "Check never reports denials")
	assert.Empty(t, up.addrs(), "Check never dials")

	p.SetPolicy(Policy{Allow: []string{"rebind.example.com"}, AllowPrivate: []string{"169.254.169.254"}})
	assert.True(t, p.Check(ctx, "rebind.example.com", "443", true).Allowed)
}

func TestBadHostIsDeniedOnEveryPath(t *testing.T) {
	p, _, d := newProxy(t, Policy{Allow: []string{"api.example.com"}})
	_, err := p.DialContext(context.Background(), "tcp", "exa mple.com:443")
	require.ErrorIs(t, err, errDenied)
	out := request(t, p, "CONNECT exa_mple.com:443 HTTP/1.1\r\nHost: exa_mple.com:443\r\n\r\n", "")
	assert.Contains(t, out, "400")
	assert.Equal(t, []string{"exa mple.com:bad_host", "exa_mple.com:443:bad_host"}, d.all())
}

func TestOnTunnelFiresAfterEstablishmentAndLetsAPolicyChangeClose(t *testing.T) {
	p, _, _ := newProxy(t, Policy{Allow: []string{"api.example.com", "mixed.example.com"}})
	type tunnel struct {
		host, port string
		conn       net.Conn
	}
	var (
		mu      sync.Mutex
		open    []tunnel
		pending []net.Conn
	)
	seen := make(chan struct{}, 4)
	p.OnTunnel = func(host, port string) {
		mu.Lock()
		c := pending[0]
		pending = pending[1:]
		open = append(open, tunnel{host, port, c})
		mu.Unlock()
		seen <- struct{}{}
	}
	dialTunnel := func(target string) net.Conn {
		client, server := net.Pipe()
		mu.Lock()
		pending = append(pending, client)
		mu.Unlock()
		go p.ServeConn(server)
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		_, err := io.WriteString(client, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		require.NoError(t, err)
		buf := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_, err = io.ReadFull(client, buf)
		require.NoError(t, err)
		<-seen
		return client
	}
	a := dialTunnel("api.example.com:443")
	k := dialTunnel("mixed.example.com:443")

	mu.Lock()
	require.Len(t, open, 2)
	assert.Equal(t, "api.example.com", open[0].host)
	assert.Equal(t, "443", open[0].port)
	snapshot := append([]tunnel(nil), open...)
	mu.Unlock()

	p.SetPolicy(Policy{Allow: []string{"mixed.example.com"}})
	var closed atomic.Int32
	for _, tn := range snapshot {
		if !p.Allowed(tn.host, tn.port) {
			_ = tn.conn.Close()
			closed.Add(1)
		}
	}
	assert.Equal(t, int32(1), closed.Load())
	_, err := a.Read(make([]byte, 1))
	assert.Error(t, err, "the tunnel to a host that left the list is gone")

	_, err = io.WriteString(k, "ping\n")
	require.NoError(t, err)
	got := make([]byte, len("echo:PING\n"))
	_, err = io.ReadFull(k, got)
	require.NoError(t, err)
	assert.Equal(t, "echo:PING\n", string(got))
	_ = k.Close()
}

func TestOnTunnelNotCalledForRefusedTunnel(t *testing.T) {
	p, _, _ := newProxy(t, Policy{Allow: []string{"api.example.com"}})
	called := false
	p.OnTunnel = func(string, string) { called = true }
	out := request(t, p, "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n", "")
	assert.Contains(t, out, "403")
	assert.False(t, called)
}

func TestClosingTheClientSideClosesTheUpstreamToo(t *testing.T) {
	upSide := make(chan net.Conn, 1)
	p, _, _ := newProxy(t, Policy{Allow: []string{"api.example.com"}})
	p.Dial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		upSide <- b
		return a, nil
	}
	client, server := net.Pipe()
	go p.ServeConn(server)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(client, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
	require.NoError(t, err)
	_, err = io.ReadFull(client, make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n")))
	require.NoError(t, err)
	up := <-upSide

	require.NoError(t, server.Close()) // what a policy switch does to the guest side
	_ = up.SetReadDeadline(time.Now().Add(time.Second))
	_, err = up.Read(make([]byte, 1))
	require.Error(t, err)
	var ne net.Error
	assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the upstream connection was still open: %v", err)
}

func TestBlockedRangesCoverEverySSRFDenyRange(t *testing.T) {
	for _, n := range registry.SSRFDenyRanges {
		first, ok := netip.AddrFromSlice(n.IP)
		require.True(t, ok, n.String())
		first = first.Unmap()
		assert.True(t, Blocked(first), "%s start %s", n, first)
		last := first.AsSlice()
		ones, bits := n.Mask.Size()
		for i := ones; i < bits; i++ {
			last[i/8] |= 0x80 >> (i % 8)
		}
		end, _ := netip.AddrFromSlice(last)
		assert.True(t, Blocked(end), "%s end %s", n, end)
	}
	for _, a := range []string{"2002:c000:204::1", "2001:0:4136:e378::1", "64:ff9b:1::1", "::2", "100::1", "fec0::1", "feff::1"} {
		assert.True(t, Blocked(netip.MustParseAddr(a)), a)
	}
	assert.False(t, Blocked(netip.MustParseAddr("2606:4700::1111")))
}
