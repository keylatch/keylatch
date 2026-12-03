//go:build keylatch_ci_upstream

package brokerd

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/keylatch/keylatch/internal/paths"
)

// ciUpstreamName is the file the broker CI's test writes to say which host to
// point at which address, and which certificate authority signed its server.
// Only root or an administrator can write where it lives, and the broker
// ignores a copy that anyone else could have written.
const ciUpstreamName = "keylatch-ci-upstream.json"

// ciHostAddr is the address the override gives the host. It is public as far as
// the egress proxy's range checks go, so those checks run as they do in
// production; the dial then goes to the test's server.
var ciHostAddr = netip.MustParseAddr("203.0.113.7")

type ciUpstream struct {
	Host string `json:"host"`
	Addr string `json:"addr"`
	CA   string `json:"ca_pem"`
}

func ciUpstreamPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(paths.ProgramData(), WindowsAdminDirName, ciUpstreamName)
	}
	return filepath.Join("/etc/keylatch", ciUpstreamName)
}

// testEgressOverride reads the test's file. It is not inlined, so the release
// check can find it in a binary's symbols.
//
//go:noinline
func testEgressOverride() *testEgress {
	path := ciUpstreamPath()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	if !onlyAdminWrites(info) {
		return nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the fixed path of the CI file
	if err != nil {
		return nil
	}
	var up ciUpstream
	if json.Unmarshal(raw, &up) != nil || up.Host == "" || up.Addr == "" {
		return nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM([]byte(up.CA)) {
		return nil
	}
	return &testEgress{
		resolver: ciResolver{host: up.Host},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 15 * time.Second}
			if addr == net.JoinHostPort(ciHostAddr.String(), "443") {
				return d.DialContext(ctx, network, up.Addr)
			}
			return d.DialContext(ctx, network, addr)
		},
		roots: roots,
	}
}

// ciResolver gives one host a fixed address and resolves every other name as
// the system does.
type ciResolver struct{ host string }

func (r ciResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if host == r.host {
		return []netip.Addr{ciHostAddr}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}
