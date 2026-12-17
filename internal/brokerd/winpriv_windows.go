package brokerd

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// withBackupRestore enables the backup and restore privileges that an elevated
// token holds but has switched off, and returns the call that puts them back.
// An open with FILE_FLAG_BACKUP_SEMANTICS then reaches the security descriptor
// of a directory whose DACL names nobody but SYSTEM and the service: the
// Administrators who own it are not in that DACL, and without these privileges
// the open is refused. A shell that has them on, such as Git Bash, hides this.
// A privilege the token does not hold is skipped, and the open reports the
// refusal if it was needed.
func withBackupRestore() (restore func()) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return func() {}
	}
	var changed []windows.LUID
	for _, name := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		var luid windows.LUID
		n, err := windows.UTF16PtrFromString(name)
		if err != nil || windows.LookupPrivilegeValue(nil, n, &luid) != nil {
			continue
		}
		want := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
		var before windows.Tokenprivileges
		var n2 uint32
		if windows.AdjustTokenPrivileges(tok, false, &want, uint32(unsafe.Sizeof(before)), &before, &n2) != nil {
			continue
		}
		// The previous state lists only a privilege this call changed.
		if before.PrivilegeCount == 1 && before.Privileges[0].Attributes&windows.SE_PRIVILEGE_ENABLED == 0 {
			changed = append(changed, luid)
		}
	}
	return func() {
		defer func() { _ = tok.Close() }()
		for _, luid := range changed {
			off := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid}}}
			_ = windows.AdjustTokenPrivileges(tok, false, &off, 0, nil, nil)
		}
	}
}
