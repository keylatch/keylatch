//go:build !linux

package contained

import "net"

// Native starts children under the platform's own sandbox: Seatbelt on macOS,
// an AppContainer and a job object on Windows. Neither re-executes the binary,
// so Binary and Cgroups are kept only so callers build one value on every OS.
type Native struct {
	Binary  string
	Cgroups bool
}

// MaybeRun runs the sandbox helper or its launcher when the process was started
// as one and never returns in that case. Otherwise it returns false at once.
// Only macOS has them off Linux; nothing else re-executes the binary.
func MaybeRun() bool { return runAsHelper() }

// ListenProxy opens the forwarder's listener on a free loopback port, so runs
// do not share one.
func (*Native) ListenProxy() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
