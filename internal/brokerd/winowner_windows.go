package brokerd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
)

// openNoFollow opens path, a file or a directory, without following a reparse
// point, for reading its permissions and, for a file, its data. The attributes
// and the owner are read from the handle that is returned.
func openNoFollow(path string) (windows.Handle, windows.ByHandleFileInformation, string, error) {
	var fi windows.ByHandleFileInformation
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fi, "", err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fi, "", fileError(err)
	}
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return 0, fi, "", err
	}
	sd, err := winsec.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, fi, "", err
	}
	owner := "unknown"
	if o, _, err := sd.Owner(); err == nil && o != nil {
		owner = o.String()
	}
	return h, fi, owner, nil
}

// fileError maps the errors for a missing file to os.ErrNotExist and leaves the
// rest as they are.
func fileError(err error) error {
	if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND { //nolint:errorlint // syscall.Errno compared with its constants
		return os.ErrNotExist
	}
	return err
}

// giveToAdministrators makes the Administrators the owner of path, through a
// handle opened without following a reparse point; a reparse point is refused.
func giveToAdministrators(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_OWNER, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fileError(err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New(path + " is a junction or another link, so what it names is not touched")
	}
	admins, err := windows.StringToSid(sidAdminsGroup)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}

// adminOwned fails when path is a reparse point or is not owned by the
// Administrators or SYSTEM, judged on a handle opened without following a link.
func adminOwned(path string) error {
	h, fi, owner, err := openNoFollow(path)
	if err != nil {
		return err
	}
	_ = windows.CloseHandle(h)
	return vetOwnedByAdmin(path, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, owner)
}

// readAdminOwnedFile reads a regular file that an administrator or SYSTEM owns,
// from the handle that was checked: a link, a directory or another owner is
// refused. A missing file is os.ErrNotExist.
func readAdminOwnedFile(path string) ([]byte, error) {
	h, fi, owner, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	defer func() { _ = f.Close() }()
	if err := vetOwnedByAdmin(path, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, owner); err != nil {
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, errors.New(path + " is a directory, not a key file")
	}
	return io.ReadAll(io.LimitReader(f, 1<<16))
}

// checkAdminDir checks the directory of presence keys as the install made it:
// not a link, an administrator's, protected, and open to nobody but SYSTEM, the
// Administrators and (to read) the service.
func checkAdminDir(path, serviceSID string) error {
	// One handle, opened without following a link, answers every question: what
	// it is, who owns it and what its DACL says, so nothing is read by path after
	// it was looked at.
	h, fi, ownerSID, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err := vetOwnedByAdmin(path, fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, ownerSID); err != nil {
		return err
	}
	sd, err := winsec.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New(path + " has no DACL, so anyone may use it")
	}
	var aces []aceFacts
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		aces = append(aces, aceFacts{
			SID:         (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(), //nolint:gosec // the SID is stored inline from SidStart, as the ACE layout defines
			Mask:        uint32(ace.Mask),
			InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
		})
	}
	return vetAdminDirACL(path, ownerSID, ctl&windows.SE_DACL_PROTECTED != 0, aces, serviceSID)
}

// openSecureDir makes the directory at path with an explicit owner and DACL, or
// opens the one that is there without following a link, and returns the handle.
// An existing directory is used only when it is not a reparse point and an
// administrator or SYSTEM owns it; its owner is never changed.
func openSecureDir(path, sddl string) (windows.Handle, error) {
	sd, err := winsec.SecurityDescriptorFromString("O:BA" + sddl)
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
		return 0, fmt.Errorf("create: %w", err)
	}
	diagOpen(path)
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		diagOpen(path)
		return 0, fmt.Errorf("open: %w", err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return 0, fmt.Errorf("info: %w", err)
	}
	owned, err := winsec.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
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
