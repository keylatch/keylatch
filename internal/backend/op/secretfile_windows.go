//go:build windows

package op

import (
	"fmt"
	"os"
)

// checkSecretFile accepts a regular file. Windows has no Unix mode bits; the
// file's ACL is the operator's to set.
func checkSecretFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}
