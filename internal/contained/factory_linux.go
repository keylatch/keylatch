package contained

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// The connection factory is how a sandbox started by the helper reaches the
// broker's egress proxy without a path: the sandbox's init holds one end of a
// socket pair, the broker the other. For each connection the forwarder needs,
// the init writes factoryRequest and the broker answers with one byte, carrying
// a connected socket as SCM_RIGHTS when it could open one and factoryRefused
// when it could not.
const (
	factoryRequest = 'c'
	factoryOpened  = 'o'
	factoryRefused = 'n'
)

var errFactoryRefused = errors.New("contained: the broker refused the egress connection")

// factoryDialer returns the forwarder's dial function over the factory on fd.
// The descriptor is closed on exec, so the command the init starts never
// inherits it.
func factoryDialer(fd int) func() (net.Conn, error) {
	unix.CloseOnExec(fd)
	var mu sync.Mutex
	return func() (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		for {
			_, err := unix.Write(fd, []byte{factoryRequest})
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				return nil, err
			}
			break
		}
		return recvConn(fd)
	}
}

// recvConn reads the factory's answer and returns the connection it carries.
func recvConn(fd int) (net.Conn, error) {
	var reply [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	for {
		n, oobn, _, _, err := unix.Recvmsg(fd, reply[:], oob, unix.MSG_CMSG_CLOEXEC)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, errors.New("contained: the broker closed the egress factory")
		}
		fds, err := socketFDs(oob[:oobn])
		if err != nil {
			return nil, err
		}
		if reply[0] != factoryOpened || len(fds) != 1 {
			for _, f := range fds {
				_ = unix.Close(f)
			}
			return nil, errFactoryRefused
		}
		f := os.NewFile(uintptr(fds[0]), "egress")
		defer func() { _ = f.Close() }()
		return net.FileConn(f)
	}
}

// socketFDs returns the descriptors a control message buffer carries.
func socketFDs(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("contained: parse control message: %w", err)
	}
	var out []int
	for i := range msgs {
		fds, err := unix.ParseUnixRights(&msgs[i])
		if err != nil {
			continue
		}
		out = append(out, fds...)
	}
	return out, nil
}
