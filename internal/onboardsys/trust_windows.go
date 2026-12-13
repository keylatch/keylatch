//go:build windows

package onboardsys

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
)

// SystemSudo has no meaning on Windows.
func SystemSudo() string { return "" }

// SystemPowerShell is Windows PowerShell at its place under the system
// directory, which the shell reports and the environment cannot change.
func SystemPowerShell() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_System, 0)
	if err != nil {
		return ""
	}
	p := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(p)); err != nil {
		return ""
	}
	return p
}

// ElevatedEnv is everything the privileged install inherits: the system
// directory and ProgramData as the shell reports them, and the executable's
// path for the PowerShell script.
func ElevatedEnv(self string) []string {
	env := []string{ElevateExeVar + "=" + self}
	for name, id := range map[string]*windows.KNOWNFOLDERID{"SystemRoot": windows.FOLDERID_Windows, "ProgramData": windows.FOLDERID_ProgramData} {
		if dir, err := windows.KnownFolderPath(id, 0); err == nil {
			env = append(env, name+"="+dir)
		}
	}
	return env
}

// TrustedExecutable resolves path and reports that it lies under a Program
// Files folder (as the shell reports them) and that only SYSTEM, the
// Administrators and TrustedInstaller can change the file and every directory
// from it up to and including that folder. Above it, the drive root lets any
// user create folders, which cannot replace a folder that is not theirs.
func TrustedExecutable(exe string) (string, bool) {
	path, err := CheckTrustedExecutable(exe)
	return path, err == nil
}

// CheckTrustedExecutable is TrustedExecutable with the reason it fails: the
// folder above the program that is not under Program Files, whose owner is not
// an administrator, or whose access list lets someone else change it, naming the
// account and the entry.
func CheckTrustedExecutable(exe string) (string, error) {
	return checkTrustedUnder(exe, windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86)
}

// TrustedProgram is TrustedExecutable; Windows needs no digest, because the
// check requires every place above the file to be closed to users.
func TrustedProgram(exe string) (string, string, bool) {
	path, ok := TrustedExecutable(exe)
	return path, "", ok
}

// TrustedSystemTool resolves path and reports that it lies under the Windows
// system directory and that only SYSTEM, the Administrators and
// TrustedInstaller can change it and every folder up to the Windows folder.
func TrustedSystemTool(path string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	if sys, err := windows.KnownFolderPath(windows.FOLDERID_System, 0); err != nil || !strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(filepath.Clean(sys))+`\`) {
		return "", false
	}
	return trustedUnder(resolved, windows.FOLDERID_Windows)
}

// trustedUnder checks exe against the folders the shell reports for roots.
func trustedUnder(exe string, roots ...*windows.KNOWNFOLDERID) (string, bool) {
	path, err := checkTrustedUnder(exe, roots...)
	return path, err == nil
}

// checkTrustedUnder is trustedUnder with the reason it fails.
func checkTrustedUnder(exe string, roots ...*windows.KNOWNFOLDERID) (string, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", exe, err)
	}
	var top string
	var tops []string
	for _, id := range roots {
		root, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			continue
		}
		tops = append(tops, filepath.Clean(root))
		if strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(filepath.Clean(root))+`\`) {
			top = filepath.Clean(root)
		}
	}
	if top == "" {
		return "", fmt.Errorf("%s is not under %s", resolved, strings.Join(tops, " or "))
	}
	for p := resolved; ; p = filepath.Dir(p) {
		sd, err := winsec.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return "", fmt.Errorf("read the owner and access list of %s: %w", p, err)
		}
		if err := adminOnlyDescriptor(sd); err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		if strings.EqualFold(p, top) {
			return resolved, nil
		}
	}
}

// adminOnlyDescriptor fails unless the owner is the administrator and only
// SYSTEM, the Administrators and TrustedInstaller hold a right that changes the
// object, and says which owner or entry does not. Inherit-only entries do not
// apply to the object itself.
func adminOnlyDescriptor(sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("its owner cannot be read")
	}
	if !adminSID(owner) {
		return fmt.Errorf("its owner is %s, not SYSTEM, the Administrators or TrustedInstaller", accountName(owner))
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		// No DACL grants everyone full access.
		return errors.New("it has no access list, which lets everyone change it")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("entry %d of its access list cannot be read: %w", i, err)
		}
		switch classifyACE(ace.Header.AceType, ace.Header.AceFlags, uint32(ace.Mask)) {
		case aceIgnore:
			continue
		case aceUnknown:
			return fmt.Errorf("entry %d of its access list is of type 0x%x, which the check cannot read", i, ace.Header.AceType)
		}
		if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !adminSID(sid) { //nolint:gosec // the SID is stored inline from SidStart, as the ACE layout defines
			return fmt.Errorf("entry %d of its access list lets %s change it (rights 0x%x)", i, accountName(sid), uint32(ace.Mask))
		}
	}
	return nil
}

// accountName is the account a SID names, with the SID, for a message.
func accountName(sid *windows.SID) string {
	if account, domain, _, err := sid.LookupAccount(""); err == nil {
		if domain != "" {
			account = domain + `\` + account
		}
		return account + " (" + sid.String() + ")"
	}
	return sid.String()
}

// adminSID reports SYSTEM, the Administrators group and TrustedInstaller.
func adminSID(sid *windows.SID) bool {
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"} {
		if want, err := windows.StringToSid(s); err == nil && sid.Equals(want) {
			return true
		}
	}
	return false
}

// SystemDirectory is the system directory as the shell reports it, which the
// environment cannot change.
func SystemDirectory() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_System, 0); err == nil {
		return dir
	}
	return `C:\Windows\System32`
}
