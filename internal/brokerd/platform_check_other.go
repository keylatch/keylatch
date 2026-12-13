//go:build !linux

package brokerd

// CheckPlatform reports whether this machine can run the system broker. macOS
// and Windows have what it needs; the installers check the rest.
func CheckPlatform() error { return nil }

// OnWSL is false away from Linux.
func OnWSL() bool { return false }
