//go:build windows

package dockersetup

import "errors"

// fileOwner is not known on Windows, where only the named pipe is used.
func fileOwner(string) (int, error) { return 0, errors.New("owner not known") }
