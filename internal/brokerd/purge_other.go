//go:build !windows

package brokerd

// systemDirectory is the Windows system directory; off Windows no program runs from it.
func systemDirectory() string { return `C:\Windows\System32` }

// NewWindowsNative returns nothing off Windows: there is no AppContainer and no CNG.
func NewWindowsNative() WinNative { return nil }
