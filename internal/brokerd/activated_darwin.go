package brokerd

import (
	"net"

	"github.com/keylatch/keylatch/internal/presence"
)

// launchdSocketName names the socket in the job's Sockets dictionary.
const launchdSocketName = "Listeners"

// launchdListener is the socket launchd made for the daemon. A daemon that
// launchd did not start, or a build that cannot take sockets from it, gets none
// and binds a path of its own.
func launchdListener() (*net.UnixListener, bool) {
	l, err := presence.LaunchdListener(launchdSocketName)
	if err != nil {
		return nil, false
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, false
	}
	return ul, true
}
