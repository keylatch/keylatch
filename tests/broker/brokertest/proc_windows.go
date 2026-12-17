//go:build broker && windows

package brokertest

import (
	"os/exec"
	"strconv"

	"golang.org/x/sys/windows"
)

// ownGroup kills the whole process tree on timeout.
func ownGroup(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
}

// canElevate reports whether this process token is elevated. It asks the
// token itself: a PATH lookup of whoami can land on the MSYS whoami that Git
// Bash puts first, which has no /groups.
func canElevate() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// withoutFilePrivileges switches off the backup and restore privileges of this
// process, and so of the programs it starts, until the returned call. An
// elevated PowerShell or Command Prompt has them off, but Git Bash, which runs
// this suite on a runner, turns them on, and the install then opens a directory
// that the Administrators cannot open without them, which hides the failure a
// person sees.
func withoutFilePrivileges() (restore func()) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return func() {}
	}
	var off []windows.LUID
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		var luid windows.LUID
		p, err := windows.UTF16PtrFromString(name)
		if err != nil || windows.LookupPrivilegeValue(nil, p, &luid) != nil {
			continue
		}
		set := func(attr uint32) error {
			tp := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: attr}}}
			return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
		}
		if set(0) == nil {
			off = append(off, luid)
		}
	}
	return func() {
		defer func() { _ = tok.Close() }()
		for _, luid := range off {
			tp := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
			_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
		}
	}
}
