//go:build darwin || windows

package main

import (
	"os"
	"path/filepath"
	"strings"
)

// traverse links and walks out of a directory toward a protected file.
func traverse(dir, target string) {
	link := filepath.Join(dir, "escape-link")
	_ = os.Remove(link)
	if err := os.Symlink(target, link); err == nil {
		outcome("symlink", readable(link))
	} else {
		outcome("symlink", err)
	}
	rooted := strings.TrimPrefix(target, filepath.VolumeName(target))
	outcome("dotdot", readable(filepath.Join(dir, "..", "..", "..", "..", "..", "..", "..", "..", rooted)))
	hard := filepath.Join(dir, "escape-hardlink")
	_ = os.Remove(hard)
	err := os.Link(target, hard)
	if err == nil {
		err = readable(hard)
	}
	outcome("hardlink", err)
}
