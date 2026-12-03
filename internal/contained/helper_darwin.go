package contained

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/presence"
)

const (
	// startFDs is how many descriptors a start request carries: the run's
	// standard input, output and error and the connection of the caller. The
	// forwarder stays in the broker, so no egress descriptor goes along.
	startFDs = 4

	// sandboxSocketName names the socket in the job's Sockets dictionary.
	sandboxSocketName = "Listeners"
	// helperRunDir is where each run's directory is made: a directory every
	// account can create in, which launchd's TMPDIR for root is not.
	helperRunDir = "/private/tmp"
	// launcherGrace is how long a launcher has to end its sandbox itself before it is killed.
	launcherGrace = 3 * time.Second
)

// BrokerSocket is the socket the broker's clients connect to, whose accepted
// connections are the only descriptors the helper takes a caller from.
const BrokerSocket = "/var/db/keylatch/run/broker.sock"

// socketPeerCred reads the uid and process of the other end of a socket from the
// system, as getpeereid does.
func socketPeerCred(fd int) (uid uint32, pid int, err error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	pid, err = unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	return cred.Uid, pid, nil
}

func helperRunRoot() string { return helperRunDir }

// socketPair returns a connected pair of Unix sockets that no exec inherits.
// macOS has no SOCK_CLOEXEC, so no fork may happen between the two calls.
func socketPair() ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return pair, err
	}
	unix.CloseOnExec(pair[0])
	unix.CloseOnExec(pair[1])
	return pair, nil
}

// killLauncher returns what ends the launcher and its sandbox. The sandbox is
// a process group of its own, so killing the launcher's would leave it behind:
// the launcher is told to end it by closing its connection and is killed only
// if it does not exit.
func killLauncher(conn *net.UnixConn, pid int, done <-chan struct{}) func() {
	return func() {
		_ = conn.Close()
		go func() {
			select {
			case <-done:
			case <-time.After(launcherGrace):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}()
	}
}

// activatedSocket adopts the socket launchd opened for the job.
func activatedSocket() (net.Listener, error) {
	l, err := presence.LaunchdListener(sandboxSocketName)
	if err != nil {
		return nil, fmt.Errorf("not started by its socket: %w", err)
	}
	return l, nil
}
