//go:build containment && windows

package containment

// The contained runtime on Windows: the child's security descriptor denies other processes of the same user that do not hold the debug
// privilege, and a privileged reader of its environment block (the PEB) finds only a placeholder.

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/tests/containment/testdata/hosttest"
)

func TestContainedEnvironmentHoldsOnlyAPlaceholder(t *testing.T) {
	requireAppContainer(t)
	hosttest.EnvironmentHoldsOnlyAPlaceholder(t)
}

func TestContainedEnvironmentIsPrivate(t *testing.T) {
	requireAppContainer(t)
	hosttest.EnvironmentIsPrivate(t, ordinaryProcessEnvironment, debugProcessEnvironment)
}

// ordinaryProcessEnvironment reads a process's environment as an ordinary process of the same user does: with SeDebugPrivilege switched off
// for the read, because an elevated runner may hold it enabled, and the privilege bypasses a process's security descriptor.
func ordinaryProcessEnvironment(pid int) ([]byte, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close() //nolint:errcheck
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
		return nil, err
	}
	off := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid}}}
	var prev windows.Tokenprivileges
	var n uint32
	if err := windows.AdjustTokenPrivileges(token, false, &off, uint32(unsafe.Sizeof(prev)), &prev, &n); err != nil {
		return nil, err
	}
	// prev holds the privilege's earlier state only when the call changed it, so it is put back exactly as it was.
	defer func() {
		if prev.PrivilegeCount > 0 {
			_ = windows.AdjustTokenPrivileges(token, false, &prev, 0, nil, nil)
		}
	}()
	return processEnvironment(pid)
}

// debugProcessEnvironment reads a process's environment as an elevated administrator does, with SeDebugPrivilege enabled.
func debugProcessEnvironment(pid int) ([]byte, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close() //nolint:errcheck
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid); err != nil {
		return nil, err
	}
	privs := windows.Tokenprivileges{PrivilegeCount: 1, Privileges: [1]windows.LUIDAndAttributes{{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}}}
	if err := windows.AdjustTokenPrivileges(token, false, &privs, uint32(unsafe.Sizeof(privs)), nil, nil); err != nil {
		return nil, err
	}
	// The privilege is switched off again, so a later same-user read in this process is an ordinary one.
	defer func() {
		privs.Privileges[0].Attributes = 0
		_ = windows.AdjustTokenPrivileges(token, false, &privs, uint32(unsafe.Sizeof(privs)), nil, nil)
	}()
	// A token without the privilege adjusts without error and the read below is then denied, which the caller reports as unproven.
	return processEnvironment(pid)
}
