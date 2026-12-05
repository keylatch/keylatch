package contained

import (
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// helperLogHint says where to read why the helper hung up.
const helperLogHint = "see `journalctl -u keylatch-sandbox`"

// newEgressLink makes the run's connection factory: the sandbox's init gets one
// end of a socket pair, the broker serves the other. The sandbox never holds a
// path to the broker's egress socket.
func newEgressLink(spec Spec) (*egressLink, error) {
	pair, err := socketPair()
	if err != nil {
		return nil, err
	}
	local, remote := os.NewFile(uintptr(pair[0]), "egress-factory"), os.NewFile(uintptr(pair[1]), "egress-factory") //nolint:gosec // G115: descriptors fit in uintptr
	egress := filepath.Join(spec.EgressDir, EgressSocket)
	return &egressLink{
		files:   []*os.File{remote},
		abandon: func() { _ = local.Close() },
		open: func() (func(), error) {
			factory, err := net.FileConn(local)
			_ = local.Close()
			if err != nil {
				return nil, err
			}
			uc := factory.(*net.UnixConn)
			go serveEgress(uc, egress)
			return func() { _ = uc.Close() }, nil
		},
	}, nil
}

// serveEgress answers the sandbox's requests for connections to the egress
// proxy: each is a new connection to the daemon's own egress socket, whose
// caller end goes to the sandbox as a descriptor.
func serveEgress(factory *net.UnixConn, socket string) {
	var req [1]byte
	for {
		if _, err := factory.Read(req[:]); err != nil {
			return
		}
		if req[0] != factoryRequest {
			return
		}
		reply, fds := []byte{factoryRefused}, []int(nil)
		var f *os.File
		if conn, err := net.Dial("unix", socket); err == nil {
			if f, err = conn.(*net.UnixConn).File(); err == nil {
				reply, fds = []byte{factoryOpened}, []int{int(f.Fd())} //nolint:gosec // G115: descriptors fit in int
			}
			_ = conn.Close()
		}
		var oob []byte
		if fds != nil {
			oob = unix.UnixRights(fds...)
		}
		_, _, err := factory.WriteMsgUnix(reply, oob, nil)
		if f != nil {
			_ = f.Close()
		}
		if err != nil {
			return
		}
	}
}
