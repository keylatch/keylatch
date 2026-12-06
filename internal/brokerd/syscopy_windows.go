package brokerd

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// openProgram opens the resolved path for reading. Windows has no open flag that
// refuses a link in Go's os package, so the caller compares the open file with
// the one it looked at before.
func openProgram(path string) (*os.File, error) { return os.Open(path) } //nolint:gosec // G304: the program being copied

// replaceProgram renames tmp over dest. A program that is running cannot be
// replaced but can be renamed, so on a refusal the old file is set aside under a
// new name (removed at the next copy, or by a purge) and tmp takes its place.
func replaceProgram(tmp, dest string) error {
	err := os.Rename(tmp, dest)
	if err == nil {
		return nil
	}
	var tag [8]byte
	if _, rerr := rand.Read(tag[:]); rerr != nil {
		return err
	}
	aside := filepath.Join(filepath.Dir(dest), "."+filepath.Base(dest)+".old-"+hex.EncodeToString(tag[:]))
	if os.Rename(dest, aside) != nil {
		return err
	}
	if rerr := os.Rename(tmp, dest); rerr != nil {
		_ = os.Rename(aside, dest)
		return rerr
	}
	_ = os.Remove(aside)
	return nil
}

// sidAdministrators is the Administrators group.
const sidAdministrators = "S-1-5-32-544"

// programDescriptor is the protected DACL of a copied program and of its
// directory: SYSTEM and the Administrators have full control and ordinary users
// may only read and run.
func programDescriptor(dir bool) (*windows.SID, *windows.ACL, error) {
	flags := ""
	if dir {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)(A;" + flags + ";FRFX;;;BU)")
	if err != nil {
		return nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, err
	}
	admins, err := windows.StringToSid(sidAdministrators)
	return admins, dacl, err
}

const programSecurity = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION

// SecureProgramFile gives an open copied program to the Administrators and sets a
// protected DACL, on the handle and not on a path.
func SecureProgramFile(f *os.File) error {
	admins, dacl, err := programDescriptor(false)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, programSecurity, admins, nil, dacl, nil)
}

// SecureProgramDir gives the directory of the copies to the Administrators and sets
// a protected DACL that its files inherit.
func SecureProgramDir(path string) error {
	admins, dacl, err := programDescriptor(true)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, programSecurity, admins, nil, dacl, nil)
}

// ProgramFilesKeylatch is the directory the programs are copied into: Keylatch
// under the Program Files folder as the shell reports it, which the environment
// cannot change.
func ProgramFilesKeylatch() (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "Keylatch"), nil
}
