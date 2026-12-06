package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

const maxCredentialFile = 64 << 10

// fileCredential reads each field from its file per use, so rotation applies and nothing is cached.
type fileCredential struct {
	files map[string]string
}

// Value implements placeholder.Credential.
func (c *fileCredential) Value(_ context.Context, field string) ([]byte, error) {
	path, ok := c.files[field]
	if !ok {
		return nil, fmt.Errorf("session: no credential file for field %q", field)
	}
	f, err := openCredential(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCredentialFile+1))
	if err != nil {
		return nil, fmt.Errorf("session: read credential file: %w", err)
	}
	if len(data) > maxCredentialFile {
		wipe(data)
		return nil, errors.New("session: credential file is larger than 64 KiB")
	}
	out := bytes.TrimSpace(data)
	if len(out) == 0 {
		wipe(data)
		return nil, errors.New("session: credential file is empty")
	}
	value := bytes.Clone(out)
	wipe(data)
	return value, nil
}

// Close implements placeholder.Credential; nothing is cached.
func (c *fileCredential) Close() {}

// check opens every file unread, so a missing or loose one stops the session before it serves.
func (c *fileCredential) check() error {
	for field, path := range c.files {
		f, err := openCredential(path)
		if err != nil {
			return fmt.Errorf("field %q: %w", field, err)
		}
		_ = f.Close()
	}
	return nil
}

// openCredential opens a regular file that no other user can read.
func openCredential(path string) (*os.File, error) {
	if runtime.GOOS != "windows" {
		dir, err := os.Stat(filepath.Dir(path))
		if err != nil {
			return nil, fmt.Errorf("session: credential directory: %w", err)
		}
		if dir.Mode().Perm()&0o022 != 0 || !ownedByUsOrRoot(dir) {
			return nil, fmt.Errorf("session: credential directory %s must be owned by this user or root and not writable by others", filepath.Dir(path))
		}
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("session: credential file (symbolic links are refused): %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("session: credential file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("session: credential file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("session: credential file %s is readable by group or others; chmod 0600", path)
	}
	return f, nil
}

func wipe(b []byte) { clear(b) }
