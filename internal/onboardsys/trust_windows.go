//go:build windows

package onboardsys

import (
	"os"
	"path/filepath"
	"strings"
)

// trustedExecutable resolves exe and reports whether it sits under a Program
// Files directory, which only an administrator can write to.
func trustedExecutable(exe string) (string, bool) {
	path, err := resolveExecutable(exe)
	if err != nil {
		return "", false
	}
	for _, name := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		root := os.Getenv(name)
		if root == "" {
			continue
		}
		if rel, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			return path, true
		}
	}
	return "", false
}
