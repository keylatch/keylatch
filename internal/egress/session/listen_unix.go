//go:build !windows

package session

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// maxSocketPath is the shortest sun_path limit (macOS 104) minus the NUL.
const maxSocketPath = 103

// listenUnix binds a 0600 socket via a private staging directory, replacing only a stale socket in a directory we own.
func listenUnix(path string) (net.Listener, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	// MkdirTemp appends at most 10 random digits to the pattern.
	if n := len(filepath.Join(filepath.Dir(path), ".s0123456789", "s")); n > maxSocketPath {
		return nil, fmt.Errorf("socket path %s is too long for a unix socket (%d bytes staged, limit %d): choose a shorter path", path, n, maxSocketPath)
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("socket directory %s is not a directory", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("socket directory %s is writable by group or others", dir)
	}
	if !ownedByUs(info) {
		return nil, fmt.Errorf("socket directory %s is not owned by the current user", dir)
	}
	if err := clearStale(path); err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp(dir, ".s")
	if err != nil {
		return nil, fmt.Errorf("create socket staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	staged := filepath.Join(scratch, "s")
	ln, err := net.Listen("unix", staged)
	if err != nil {
		return nil, err
	}
	ul := ln.(*net.UnixListener)
	// The renamed file is removed by the server, which knows the final path.
	ul.SetUnlinkOnClose(false)
	if err := os.Chmod(staged, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	// A link, unlike a rename, never replaces a file that appeared since the stale check.
	if err := os.Link(staged, path); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("move socket into place: %w", err)
	}
	return ln, nil
}

func clearStale(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return fmt.Errorf("another process is listening on %s", path)
	}
	return os.Remove(path)
}
