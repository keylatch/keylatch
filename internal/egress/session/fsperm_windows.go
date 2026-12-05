//go:build windows

package session

import (
	"errors"
	"os"
)

func ownedByUs(os.FileInfo) bool { return true }

func ownedByUsOrRoot(os.FileInfo) bool { return true }

// openNoFollow opens a file for reading and refuses a symbolic link.
func openNoFollow(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("is a symbolic link")
	}
	return os.Open(path)
}
