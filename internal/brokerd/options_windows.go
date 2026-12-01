package brokerd

import (
	"github.com/keylatch/keylatch/internal/control"
)

func (o *Options) applyPlatform() error {
	host := NewWindowsHost()
	err := o.applyWindows(host.RootStore(AdminDir(o.StateRoot)), func(a *AccountMap) func(control.Conn) (*Identity, error) {
		return WindowsIdentifier{Sys: newWindowsSystem(AdminDir(o.StateRoot)), Accounts: a}.Identify
	})
	if err != nil {
		return err
	}
	if o.Listen == nil {
		o.Listen = func() (Listener, error) { return listenPipe(o.Socket) }
	}
	return nil
}
