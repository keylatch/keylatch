//go:build windows

package bw

import (
	"errors"
	"os"
)

// checkSecretFile accepts a regular file. Windows has no Unix mode bits; the
// file's ACL is the operator's to set. Errors never carry the path.
func checkSecretFile(path string) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("the file does not exist")
	}
	if err != nil {
		return errors.New("the file cannot be read")
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}
