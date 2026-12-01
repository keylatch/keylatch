package brokerd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
)

// Identify is unavailable without an account map; the service installs a
// WindowsIdentifier through Options.
func Identify(control.Conn) (*Identity, error) { return nil, ErrUnsupported }

type winListener struct{ *winpipe.Listener }

func (l winListener) Accept() (control.Conn, error) { return l.Listener.Accept() }

// listenPipe opens the broker pipe with the service's security descriptor.
func listenPipe(name string) (Listener, error) {
	l, err := winpipe.Listen(name, PipeSDDL(ServiceSID(WindowsServiceName)))
	if err != nil {
		return nil, fmt.Errorf("brokerd: listen on %s: %w", name, err)
	}
	return winListener{l}, nil
}

// primeConn reads the first bytes of a request before its client is
// identified: Windows lets the server read the client's token only once it
// has read from the pipe. The returned connection replays those bytes. At
// most primeSlots connections wait for their first bytes at once, and each
// for primeTimeout, so connections that send nothing cannot hold the broker.
func primeConn(c control.Conn) (control.Conn, error) {
	pc, ok := c.(*winpipe.Conn)
	if !ok {
		return c, nil
	}
	select {
	case primeSlots <- struct{}{}:
		defer func() { <-primeSlots }()
	default:
		return nil, errors.New("brokerd: too many connections are waiting to be identified")
	}
	br := bufio.NewReader(pc)
	_ = pc.SetReadDeadline(time.Now().Add(primeTimeout))
	if _, err := br.Peek(1); err != nil {
		return nil, err
	}
	_ = pc.SetReadDeadline(time.Time{})
	return replayConn{Conn: pc, r: br}, nil
}

// primeTimeout bounds how long a client may connect without sending; a client
// writes its request as soon as it connects.
const primeTimeout = time.Second

// primeSlots bounds the connections waiting for their first bytes.
var primeSlots = make(chan struct{}, 64)

// replayConn serves the bytes already read from the pipe before the rest. It
// is the pipe connection otherwise, so what asks the pipe for its client's
// token or process still can.
type replayConn struct {
	*winpipe.Conn
	r io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// The service release asks the connection for its client's token.
var _ clientTokener = replayConn{}

// windowsSystem identifies pipe clients with the system's calls and, for a
// process the service may not open, with the system helper. Descriptions are
// kept per pid and creation time, which name one process for its lifetime,
// whose token does not change.
type windowsSystem struct {
	helper *PromptClient

	mu    sync.Mutex
	known map[describedKey]ProcessIdentity
}

// knownMax bounds the kept descriptions; the set starts over when it is full.
const knownMax = 4096

func newWindowsSystem() *windowsSystem {
	return &windowsSystem{helper: newPromptClient(), known: map[describedKey]ProcessIdentity{}}
}

func (w *windowsSystem) Describe(pid int, created uint64) (ProcessIdentity, error) {
	k := describedKey{pid, created}
	w.mu.Lock()
	d, ok := w.known[k]
	w.mu.Unlock()
	if ok {
		return d, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), describeTimeout)
	defer cancel()
	d, err := w.helper.Identify(ctx, uint32(pid), created) //nolint:gosec // G115: a PID is non-negative
	if err != nil {
		return ProcessIdentity{}, err
	}
	w.mu.Lock()
	if len(w.known) >= knownMax {
		w.known = map[describedKey]ProcessIdentity{}
	}
	w.known[k] = d
	w.mu.Unlock()
	return d, nil
}

// describeTimeout bounds one description, which may start the helper.
const describeTimeout = 15 * time.Second

func (*windowsSystem) Token(c control.Conn) (string, []string, uint32, error) {
	pc, ok := c.(*winpipe.Conn)
	if !ok {
		return "", nil, 0, ErrUnsupported
	}
	return pc.ClientTokenSession()
}

func (*windowsSystem) Client(c control.Conn) (int, uint32, error) {
	pc, ok := c.(*winpipe.Conn)
	if !ok {
		return 0, 0, ErrUnsupported
	}
	pid, session, err := pc.ClientProcess()
	return int(pid), session, err
}

func (*windowsSystem) Open(pid int) (winProc, error) {
	p, err := winpeer.Open(pid)
	if err != nil {
		return nil, err
	}
	return deniedProc{p}, nil
}

// deniedProc reports an unreadable token the way the identifier expects.
type deniedProc struct{ *winpeer.Proc }

func (p deniedProc) SID() (string, error) {
	sid, err := p.Proc.SID()
	if errors.Is(err, winpeer.ErrTokenDenied) {
		return "", errTokenDenied
	}
	return sid, err
}
