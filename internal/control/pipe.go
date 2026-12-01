package control

import (
	"fmt"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/winpipe"
)

// pipePrefix starts the path of every Windows named pipe.
const pipePrefix = `\\.\pipe\`

func isPipePath(path string) bool { return strings.HasPrefix(path, pipePrefix) }

func pipeExists(path string) bool { return winpipe.Exists(path) }

// brokerServiceSID is the SID of the account the Windows broker service runs
// as (NT SERVICE\keylatch): the client talks to nothing else on the broker pipe.
var brokerServiceSID = winpipe.ServiceSID("keylatch")

// processSID returns the account SID of a process, for checking who serves a
// pipe. Tests replace it; it is implemented on Windows only.
var processSID = func(pid uint32) (string, error) { return "", winpipe.ErrUnsupported }

// selfSID returns the SID of the current account; it is implemented on Windows
// only.
var selfSID = func() (string, error) { return "", winpipe.ErrUnsupported }

// dialPipe connects to the pipe and checks who serves it (the broker service,
// or this account for the in-user daemon), so a pipe planted by another account
// is never trusted.
func (c *Client) dialPipe() (Conn, error) {
	conn, err := winpipe.Dial(c.socket, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	want, who := brokerServiceSID, "the broker service"
	if !c.broker {
		var err error
		if want, err = selfSID(); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("control: read this account: %w", err)
		}
		who = "this account"
	}
	var sid string
	if c.broker {
		// A user may not open the service's process, so the broker pipe is
		// known by its owner, which the service sets to itself.
		sid, err = conn.OwnerSID()
	} else {
		var pid uint32
		if pid, err = conn.ServerProcess(); err == nil {
			sid, err = processSID(pid)
		}
	}
	if err == nil && sid != want {
		err = fmt.Errorf("pipe served by %s", sid)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("control: refusing a pipe not served by %s: %w", who, err)
	}
	return conn, nil
}
