package contained

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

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
		for _, key := range []string{"Uid:", "Gid:", "CapInh:", "CapPrm:", "CapEff:", "CapAmb:", "CapBnd:", "NoNewPrivs:", "Seccomp:"} {
			if strings.HasPrefix(line, key) {
				facts = append(facts, strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return strings.Join(facts, ", ")
}

// setidCaps are the two capabilities the helper needs and holds: to switch the
// groups and the group, and the user, of the launcher it starts.
const setidCaps = 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID

// setidOnly reduces what the helper holds to exactly the two capabilities it
// needs, effective and permitted, with nothing inheritable. It fails, saying
// what is held, when either is not permitted at all: the helper could not start
// the run for anyone, and refuses to serve rather than fail each request.
func setidOnly(data *[2]unix.CapUserData) error {
	if data[0].Permitted&setidCaps != setidCaps {
		return fmt.Errorf("the helper needs CAP_SETUID and CAP_SETGID and is permitted %#x of them (permitted %#x%08x, effective %#x%08x)",
			data[0].Permitted&setidCaps, data[1].Permitted, data[0].Permitted, data[1].Effective, data[0].Effective)
	}
	data[0] = unix.CapUserData{Effective: setidCaps, Permitted: setidCaps}
	data[1] = unix.CapUserData{}
	return nil
}

// prepareHelper makes the helper hold only CAP_SETUID and CAP_SETGID, effective
// in every thread, and checks that it does. The service manager is asked for
// these and nothing else, but what it leaves effective is not the helper's to
// assume: a process that cannot switch accounts serves no one.
func prepareHelper() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("read the helper's capabilities: %w", err)
	}
	if err := setidOnly(&data); err != nil {
		return err
	}
	// Capabilities belong to a thread, and a run is started from any of them.
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 { //nolint:gosec // G103: the call reads the structures
		return fmt.Errorf("set the helper's capabilities: %w", errno)
	}
	hdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var got [2]unix.CapUserData
	if err := unix.Capget(&hdr, &got[0]); err != nil {
		return fmt.Errorf("read the helper's capabilities: %w", err)
	}
	if got[0].Effective&setidCaps != setidCaps {
		return fmt.Errorf("the helper's CAP_SETUID and CAP_SETGID are not effective (%s)", processFacts())
	}
	return nil
}
