//go:build windows

package winprompt

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const desktopSwitch = 0x0100 // DESKTOP_SWITCHDESKTOP

var (
	user32            = windows.NewLazySystemDLL("user32.dll")
	procOpenDesktop   = user32.NewProc("OpenDesktopW")
	procSwitchDesktop = user32.NewProc("SwitchDesktop")
	procCloseDesktop  = user32.NewProc("CloseDesktop")
)

func openDesktop(name string) (windows.Handle, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, _, callErr := procOpenDesktop.Call(uintptr(unsafe.Pointer(n)), 0, 0, desktopSwitch)
	if h == 0 {
		return 0, fmt.Errorf("open the %s desktop: %w", name, callErr)
	}
	return windows.Handle(h), nil
}

// ShowSecureDesktop makes the Winlogon desktop the one the person sees and
// returns the function that puts the user's own desktop back. A process on
// that desktop that was never switched to would show nothing.
func ShowSecureDesktop() (restore func(), err error) {
	secure, err := openDesktop("Winlogon")
	if err != nil {
		return nil, err
	}
	if r, _, callErr := procSwitchDesktop.Call(uintptr(secure)); r == 0 {
		_, _, _ = procCloseDesktop.Call(uintptr(secure))
		return nil, fmt.Errorf("switch to the secure desktop: %w", callErr)
	}
	return func() {
		if def, err := openDesktop("Default"); err == nil {
			_, _, _ = procSwitchDesktop.Call(uintptr(def))
			_, _, _ = procCloseDesktop.Call(uintptr(def))
		}
		_, _, _ = procCloseDesktop.Call(uintptr(secure))
	}, nil
}
