//go:build windows

package brokerd

import (
	"path/filepath"

	"github.com/keylatch/keylatch/internal/brokerd/keys"
	"github.com/keylatch/keylatch/internal/control"
)

// applyWindows fills in what the Windows service needs and the caller left
// unset: the device root from the CNG-sealed file, the account map, and
// presence. Presence is the account password typed into a prompt the system
// helper shows on the secure desktop and the service checks with LogonUserW; an
// account with a Windows Hello key enrolled by an administrator must answer with
// Hello instead. identify is the platform's peer lookup.
func (o *Options) applyWindows(root keys.RootStore, identify func(*AccountMap) func(control.Conn) (*Identity, error)) error {
	accounts, err := OpenAccounts(filepath.Join(o.StateRoot, "accounts.json"))
	if err != nil {
		return err
	}
	if o.Root == nil {
		o.Root = root.Load
	}
	if o.Home == nil {
		o.Home = accounts.homeOf
	}
	if o.Identify == nil && identify != nil {
		o.Identify = identify(accounts)
	}
	if o.Presence == nil {
		o.Presence = &WindowsPresence{
			Prompt: &PromptPresence{Check: &PasswordCheck{Accounts: accounts}, Client: newPromptClient()},
			Hello:  &HelloPresence{Keys: DirKeys{Dir: filepath.Join(AdminDir(o.StateRoot), "presence"), NameOf: accounts.SID}},
		}
	}
	return nil
}
