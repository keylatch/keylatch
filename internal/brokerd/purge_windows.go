//go:build windows

package brokerd

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// systemDirectory is the system directory as the shell reports it, which the
// environment cannot change.
func systemDirectory() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_System, 0); err == nil {
		return dir
	}
	return `C:\Windows\System32`
}

// NewWindowsNative returns the AppContainer and CNG calls of this machine.
func NewWindowsNative() WinNative { return windowsNative{} }

type windowsNative struct{}

var appContainerMoniker = regexp.MustCompile(`^keylatch\.contained\.[0-9a-f]{16}\.[0-9a-f]{12}$`)

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// AppContainers reads the profiles of contained runs from the user hives that are
// loaded. The accounts of ProfileList whose hive is not loaded are returned as
// unreached: nothing here can read their registry.
func (windowsNative) AppContainers() ([]AppContainerEntry, []string, error) {
	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = users.Close() }()
	hives, err := users.ReadSubKeyNames(-1)
	if err != nil {
		return nil, nil, err
	}
	loaded := map[string]bool{}
	var found []AppContainerEntry
	for _, hive := range hives {
		// Only the hives named by an account's SID: not the .DEFAULT alias nor the _Classes of a hive.
		if _, err := windows.StringToSid(hive); err != nil {
			continue
		}
		loaded[hive] = true
		mappings, err := registry.OpenKey(registry.USERS, hive+`\`+appContainerMappings, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue // no AppContainer profiles in this hive
		}
		subs, err := mappings.ReadSubKeyNames(-1)
		_ = mappings.Close()
		if err != nil {
			return nil, nil, err
		}
		for _, sub := range subs {
			k, err := registry.OpenKey(registry.USERS, hive+`\`+appContainerMappings+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, err := k.GetStringValue("Moniker")
			_ = k.Close()
			if err == nil && appContainerMoniker.MatchString(name) {
				found = append(found, AppContainerEntry{Hive: hive, Key: sub, Name: name})
			}
		}
	}
	var unreached []string
	if list, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := list.ReadSubKeyNames(-1)
		_ = list.Close()
		for _, sid := range sids {
			if (strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-")) && !loaded[sid] {
				unreached = append(unreached, sid)
			}
		}
	}
	return found, unreached, nil
}

var deleteProfile = windows.NewLazySystemDLL("userenv.dll").NewProc("DeleteAppContainerProfile")

// DeleteAppContainer deletes a profile of the calling account with the system
// call. A profile in another account's hive is reached through the registry only:
// the system call acts on the caller's own, so that account's profile folder stays.
func (windowsNative) DeleteAppContainer(e AppContainerEntry) (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	if e.Hive == user.User.Sid.String() {
		name, err := windows.UTF16PtrFromString(e.Name)
		if err != nil {
			return "", err
		}
		if hr, _, _ := deleteProfile.Call(uintptr(unsafe.Pointer(name))); hr != 0 {
			return "", fmt.Errorf("DeleteAppContainerProfile: HRESULT %#x", hr)
		}
		return "deleted with the system call", nil
	}
	if err := registry.DeleteKey(registry.USERS, e.Hive+`\`+appContainerMappings+`\`+e.Key); err != nil {
		return "", fmt.Errorf("delete the registry entry of %s in %s: %w", e.Name, e.Hive, err)
	}
	return "registry entry of account " + e.Hive + " removed; that account's profile folder is left", nil
}

// CNG names (ncrypt.h).
const (
	cngMachineKeyFlag = 0x20
	cngBadKeyset      = 0x80090016
	cngPermission     = 0x80090010
	cngAccessDenied   = 0x80070005
)

var (
	cngProviders  = []string{"Microsoft Platform Crypto Provider", "Microsoft Software Key Storage Provider"}
	ncrypt        = windows.NewLazySystemDLL("ncrypt.dll")
	cngOpenStore  = ncrypt.NewProc("NCryptOpenStorageProvider")
	cngOpenKey    = ncrypt.NewProc("NCryptOpenKey")
	cngDeleteKey  = ncrypt.NewProc("NCryptDeleteKey")
	cngFreeObject = ncrypt.NewProc("NCryptFreeObject")
)

var errRootKeyDenied = errors.New("the key's access list does not admit this account")

// openRootKey opens the machine key the device root is sealed with, in whichever
// provider holds it. It returns 0 and no error when there is no such key.
func openRootKey() (provider, key uintptr, err error) {
	for _, name := range cngProviders {
		var prov uintptr
		if r, _, _ := cngOpenStore.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0); r != 0 {
			continue // the provider is not on this machine
		}
		var k uintptr
		r, _, _ := cngOpenKey.Call(prov, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(windowsRootKeyName))), 0, cngMachineKeyFlag)
		switch uint32(r) {
		case 0:
			return prov, k, nil
		case cngBadKeyset:
			_, _, _ = cngFreeObject.Call(prov)
		case cngPermission, cngAccessDenied:
			_, _, _ = cngFreeObject.Call(prov)
			return 0, 0, errRootKeyDenied
		default:
			_, _, _ = cngFreeObject.Call(prov)
			return 0, 0, fmt.Errorf("NCryptOpenKey: status %#x", uint32(r))
		}
	}
	return 0, 0, nil
}

// RootKeyExists reports whether the device root's key exists. A key whose access
// list refuses this account exists.
func (windowsNative) RootKeyExists() (bool, error) {
	prov, key, err := openRootKey()
	switch {
	case errors.Is(err, errRootKeyDenied):
		return true, nil
	case err != nil:
		return false, err
	case key == 0:
		return false, nil
	}
	_, _, _ = cngFreeObject.Call(key)
	_, _, _ = cngFreeObject.Call(prov)
	return true, nil
}

// DeleteRootKey deletes the device root's key. Its access list names SYSTEM and
// the service only, so when this account is refused the call is made again as
// SYSTEM, with a token taken from winlogon.exe; an elevated administrator holds
// the privilege that takes.
func (windowsNative) DeleteRootKey() error {
	err := deleteRootKey()
	if errors.Is(err, errRootKeyDenied) {
		return asSystem(deleteRootKey)
	}
	return err
}

func deleteRootKey() error {
	prov, key, err := openRootKey()
	if err != nil || key == 0 {
		return err
	}
	defer func() { _, _, _ = cngFreeObject.Call(prov) }()
	// A deleted key's handle is freed by the call.
	if r, _, _ := cngDeleteKey.Call(key, 0); r != 0 {
		_, _, _ = cngFreeObject.Call(key)
		return fmt.Errorf("NCryptDeleteKey: status %#x", uint32(r))
	}
	return nil
}

// asSystem runs fn on this thread with the identity of SYSTEM.
func asSystem(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := enablePrivilege("SeDebugPrivilege"); err != nil {
		return fmt.Errorf("become SYSTEM: %w", err)
	}
	tok, err := systemToken()
	if err != nil {
		return fmt.Errorf("become SYSTEM: %w", err)
	}
	defer func() { _ = tok.Close() }()
	if err := windows.SetThreadToken(nil, tok); err != nil {
		return fmt.Errorf("become SYSTEM: %w", err)
	}
	defer func() { _ = windows.RevertToSelf() }()
	return fn()
}

func enablePrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer func() { _ = tok.Close() }()
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

// systemToken duplicates the token of winlogon.exe, which runs as SYSTEM, as an
// impersonation token.
func systemToken() (windows.Token, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap) //nolint:errcheck // nothing to do about a failed close
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if !strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), "winlogon.exe") {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if err != nil {
			return 0, err
		}
		defer windows.CloseHandle(h) //nolint:errcheck // nothing to do about a failed close
		var tok, dup windows.Token
		if err := windows.OpenProcessToken(h, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &tok); err != nil {
			return 0, err
		}
		defer func() { _ = tok.Close() }()
		if err := windows.DuplicateTokenEx(tok, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &dup); err != nil {
			return 0, err
		}
		return dup, nil
	}
	return 0, errors.New("winlogon.exe is not running")
}
