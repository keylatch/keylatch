package brokerd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// ownSystem is not used on Windows, which gives its copies through SecureProgramPath.
func ownSystem(string) error {
	return errors.New("brokerd: this system's ownership is set through the Windows host")
}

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
	aside := dest + ".old-" + hex.EncodeToString(tag[:])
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

// SecureProgramPath gives a copied program, or the directory that holds it, to
// the Administrators and sets a protected DACL: SYSTEM and the Administrators have
// full control and ordinary users may only read and run it.
func SecureProgramPath(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	flags := ""
	if info.IsDir() {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)(A;" + flags + ";FRFX;;;BU)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.StringToSid(sidAdministrators)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, admins, nil, dacl, nil)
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
