package paths

import "github.com/keylatch/keylatch/internal/winpeer"

// defaultControlPipe is the in-user control pipe, \\.\pipe\keylatch-<account SID>-control.
// The SID, not the account name, keeps DOMAIN\bob and LOCAL\bob apart and keeps
// another local user from guessing the name to claim it first. It is empty when
// the SID cannot be read, so the daemon fails to start instead of sharing a name.
func defaultControlPipe(Lookup) string {
	sid, err := winpeer.Self()
	if err != nil {
		return ""
	}
	return `\\.\pipe\keylatch-` + sid + "-control"
}
