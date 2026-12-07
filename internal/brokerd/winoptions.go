//go:build windows

package brokerd

import (
	"errors"
	"fmt"
	"os"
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
	// The directory of presence keys is checked again at every start: a standard
	// user could have made it, or replaced it, since the install.
	admin := AdminDir(o.StateRoot)
	if err := checkAdminDir(admin, ServiceSID(WindowsServiceName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the presence keys are not trusted: %w", err)
	}
	// The sealed device root sits in the same directory; whoever owns it could
	// have replaced it.
	if err := adminOwned(filepath.Join(admin, WindowsRootFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the sealed device root is not trusted: %w", err)
	}
	if o.Presence == nil {
		o.Presence = &WindowsPresence{
			Prompt: &PromptPresence{Check: &PasswordCheck{Accounts: accounts}, Client: newPromptClient()},
			Hello:  &HelloPresence{Keys: newAdminDirKeys(admin, accounts.SID)},
		}
	}
	return nil
}

// newAdminDirKeys is the one place the broker builds the reader of Windows Hello
// keys under the presence directory: the directory's owner is checked, and each key
// is opened without following a reparse point, has its owner and attributes read
// from that handle, and is read from the same handle. A key a standard user owns or
// a link to one is not used.
func newAdminDirKeys(admin string, nameOf func(uint32) (string, bool)) DirKeys {
	return DirKeys{Dir: filepath.Join(admin, "presence"), NameOf: nameOf, CheckOwner: adminOwned, ReadKey: readAdminOwnedFile}
}
