package brokerd

import (
	"errors"
	"fmt"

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

type windowsSystem struct{}

func (windowsSystem) Client(c control.Conn) (int, uint32, error) {
	pc, ok := c.(*winpipe.Conn)
	if !ok {
		return 0, 0, ErrUnsupported
	}
	pid, session, err := pc.ClientProcess()
	return int(pid), session, err
}

func (windowsSystem) Open(pid int) (winProc, error) {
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
