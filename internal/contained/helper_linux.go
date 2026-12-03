package contained

import (
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// startFDs is how many descriptors a start request carries: the run's
	// standard input, output and error, the connection factory and the connection
	// of the caller.
	startFDs = 5
)

// socketPeerUID reads the uid of the process on the other end of a socket from
// the kernel.
func socketPeerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

// helperRunRoot is where each run's directory is made.
func helperRunRoot() string { return os.TempDir() }

// socketPair returns a connected pair of Unix sockets that no exec inherits.
func socketPair() ([2]int, error) {
	return unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
}

// killLauncher returns what ends the launcher and, with it, the sandbox: the
// namespace's init dies with the launcher's process group.
func killLauncher(_ *net.UnixConn, pid int, _ <-chan struct{}) func() {
	return func() { _ = syscall.Kill(-pid, syscall.SIGKILL) }
}

// activatedSocket adopts the socket systemd passed to this process.
func activatedSocket() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("not started by its socket: the helper takes the socket systemd passes it")
	}
	_ = os.Unsetenv("LISTEN_PID")
	_ = os.Unsetenv("LISTEN_FDS")
	_ = os.Unsetenv("LISTEN_FDNAMES")
	f := os.NewFile(3, "listen")
	defer func() { _ = f.Close() }()
	return net.FileListener(f)
}
