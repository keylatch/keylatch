//go:build darwin || windows

package contained

import (
	"fmt"
	"net"
)

// proxyListener is the forwarder's listener of a run on the host's loopback:
// the one the caller opened, or a new one on Spec.ProxyPort.
func proxyListener(spec Spec) (net.Listener, error) {
	if spec.ProxyListener != nil {
		return spec.ProxyListener, nil
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", spec.ProxyPort))
	if err != nil {
		return nil, fmt.Errorf("contained: the proxy port %d is in use: %w", spec.ProxyPort, err)
	}
	return l, nil
}
