package brokerd

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// adminOwned fails when path is a link or is not owned by the Administrators or
// SYSTEM.
func adminOwned(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return vetOwnedByAdmin(path, isLink(info.Mode()), "unknown")
	}
	return vetOwnedByAdmin(path, isLink(info.Mode()), owner.String())
}

// openSecureDir makes the directory at path with an explicit owner and DACL, or
// opens the one that is there without following a link, and returns the handle.
// An existing directory is used only when it is not a reparse point and an
// administrator or SYSTEM owns it; its owner is never changed.
func openSecureDir(path, sddl string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString("O:BA" + sddl)
	if err != nil {
		return 0, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: the parent is ProgramData
		return 0, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(p, sa); err != nil && err != windows.ERROR_ALREADY_EXISTS { //nolint:errorlint // a syscall.Errno compared with its constant
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	owned, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	owner, _, err := owned.Owner()
	ownerSID := "unknown"
	if err == nil && owner != nil {
		ownerSID = owner.String()
	}
	if err := vetOwnedByAdmin(path, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, ownerSID); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}
