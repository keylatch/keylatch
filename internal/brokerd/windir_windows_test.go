package brokerd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/winsec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestSecureDirRefusesAJunctionAndLeavesItsTargetAlone(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	require.NoError(t, os.Mkdir(target, 0o755))
	junction := filepath.Join(root, "keylatch-admin")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Skipf("no junctions here: %v %s", err, out)
	}
	before, err := winsec.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	err = windowsHost{}.SecureDir(junction, AdminDirSDDL(ServiceSID(WindowsServiceName)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "junction")
	after, err := winsec.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	assert.Equal(t, before.String(), after.String(), "the target's permissions were not rewritten")
}

func TestSecureDirRefusesADirectoryAStandardUserOwns(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("an elevated account owns what it makes as the Administrators")
	}
	dir := filepath.Join(t.TempDir(), "keylatch-admin")
	require.NoError(t, os.Mkdir(dir, 0o755))
	err := windowsHost{}.SecureDir(dir, AdminDirSDDL(ServiceSID(WindowsServiceName)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not by the Administrators or SYSTEM")
}
