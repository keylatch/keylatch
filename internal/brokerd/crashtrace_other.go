//go:build !windows

package brokerd

import "os"

// openCrashFile creates the crash report file for its owner only.
func openCrashFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
}
