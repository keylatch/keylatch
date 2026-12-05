//go:build !windows

package brokerd

import "os"

// ownSystem gives path to root and the group with id 0 (wheel on macOS) and sets
// mode 0755: nobody else can write it.
func ownSystem(path string) error {
	if err := os.Chown(path, 0, 0); err != nil {
		return err
	}
	return os.Chmod(path, 0o755) //nolint:gosec // G302: programs and their directory are world-executable and writable by root alone
}

// replaceProgram renames tmp over dest, which replaces a program that is running.
func replaceProgram(tmp, dest string) error { return os.Rename(tmp, dest) }
