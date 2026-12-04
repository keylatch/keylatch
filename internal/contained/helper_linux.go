package contained

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// startFDs is how many descriptors a start request carries: the run's
	// standard input, output and error, the connection factory and the connection
	// of the caller.
	startFDs = 5
)

// BrokerSocket is the socket the broker's clients connect to, whose accepted
// connections are the only descriptors the helper takes a caller from.
const BrokerSocket = "/run/keylatch/broker.sock"

// socketPeerCred reads the uid and process of the other end of a socket from the
// kernel.
func socketPeerCred(fd int) (uid uint32, pid int, err error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return cred.Uid, int(cred.Pid), nil
}

// helperRunRoot is where each run's directory is made.
func helperRunRoot() string { return os.TempDir() }

// socketPair returns a connected pair of Unix sockets that no exec inherits.
func socketPair() ([2]int, error) {
	return unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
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

// processFacts names what limits the helper's process: its user and group ids,
// its capabilities, and whether no-new-privileges and a system call filter apply.
// It is told with a start that the system refused, so the cause shows.
func processFacts() string {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err.Error()
	}
	var facts []string
	for _, line := range strings.Split(string(raw), "\n") {
		for _, key := range []string{"Uid:", "Gid:", "CapEff:", "CapBnd:", "NoNewPrivs:", "Seccomp:"} {
			if strings.HasPrefix(line, key) {
				facts = append(facts, strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return strings.Join(facts, ", ")
}
