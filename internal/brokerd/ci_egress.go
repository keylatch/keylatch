package brokerd

import (
	"context"
	"crypto/x509"
	"net"

	"github.com/keylatch/keylatch/internal/egress"
)

// testEgress is how the broker CI's test build (the keylatch_ci_upstream tag)
// points one bound host of a contained run at a server the test runs. The run's
// egress proxy still applies its policy and its range checks to the address the
// override gives the name, and every other name resolves and dials as it
// always does. A release build has none: testEgressOverride returns nil.
type testEgress struct {
	resolver egress.Resolver
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	roots    *x509.CertPool
}
