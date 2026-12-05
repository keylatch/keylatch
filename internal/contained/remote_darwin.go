package contained

import (
	"errors"
	"net"
	"path/filepath"
)

// helperLogHint says where to read why the helper hung up.
const helperLogHint = "see /var/log/keylatch-sandbox.log"

// ListenProxy opens the run's forwarder listener on a free loopback port. The
// forwarder stays in the broker, behind the run's password, and dials the
// broker's own egress socket: the sandbox has a loopback port and no path or
// descriptor to anything of the broker's.
func (*Remote) ListenProxy() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

// newEgressLink serves the run's forwarder listener in the broker.
func newEgressLink(spec Spec) (*egressLink, error) {
	l, token := spec.ProxyListener, spec.ProxyToken
	if l == nil || token == "" {
		return nil, errors.New("contained: a run through the sandbox helper needs the forwarder's listener and password")
	}
	egress := filepath.Join(spec.EgressDir, EgressSocket)
	dial := func() (net.Conn, error) { return net.Dial("unix", egress) }
	return &egressLink{
		abandon: func() { _ = l.Close() },
		open: func() (func(), error) {
			go ForwardAuthenticated(l, dial, token)
			return func() { _ = l.Close() }, nil
		},
	}, nil
}
