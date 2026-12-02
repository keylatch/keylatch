//go:build containment && windows

package containment

// The contained runtime on Windows: the child's security descriptor denies other processes of the same user, and a privileged reader of its
// environment block (the PEB) finds only a placeholder.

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
	hosttest.EnvironmentIsPrivate(t, processEnvironment, debugProcessEnvironment)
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
