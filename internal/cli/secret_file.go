package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// writeSecretFile replaces path with value and a newline, atomically: the
// value goes to a temporary file in the same directory (mode 0600), which is
// synced and renamed over path, so a reader sees the old value or the new one
// and never a partial file. A missing parent directory is created with mode
// 0700. An existing path that is a symlink or not a regular file is refused,
// so the value is never written through a link to somewhere else.
func writeSecretFile(path string, value []byte) error {
	p, err := prepareSecretFile(path)
	if err != nil {
		return err
	}
	return p.commit(value)
}

// pendingSecretFile is a temporary file, already created next to its target,
// waiting for the value. Preparing first lets a caller learn that the file
// cannot be written before it obtains a value it could not store.
type pendingSecretFile struct {
	path string
	tmp  *os.File
}

func prepareSecretFile(path string) (*pendingSecretFile, error) {
	if path == "" {
		return nil, errors.New("no file given")
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	if err := checkSecretFileTarget(path); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("write %s: %w", path, err)
	}
	return &pendingSecretFile{path: path, tmp: tmp}, nil
}

// abort removes the temporary file; the target is untouched.
func (p *pendingSecretFile) abort() {
	_ = p.tmp.Close()
	_ = os.Remove(p.tmp.Name())
}

func (p *pendingSecretFile) commit(value []byte) error {
	ok := false
	defer func() {
		if !ok {
			p.abort()
		}
	}()
	data := make([]byte, 0, len(value)+1)
	data = append(append(data, value...), '\n')
	_, werr := p.tmp.Write(data)
	clear(data)
	if werr != nil {
		return fmt.Errorf("write %s: %w", p.path, werr)
	}
	if err := p.tmp.Sync(); err != nil {
		return fmt.Errorf("write %s: %w", p.path, err)
	}
	if err := p.tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", p.path, err)
	}
	// Checked again right before the rename, which replaces a link itself
	// rather than following it, so a link planted meanwhile is also replaced.
	if err := checkSecretFileTarget(p.path); err != nil {
		return err
	}
	if err := os.Rename(p.tmp.Name(), p.path); err != nil {
		return fmt.Errorf("write %s: %w", p.path, err)
	}
	ok = true
	return nil
}

// checkSecretFileTarget refuses an existing path that is not a regular file.
func checkSecretFileTarget(path string) error {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check %s: %w", path, err)
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to write a secret through it", path)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file; refusing to replace it", path)
	}
	return nil
}

// readSecretFile reads a one-line secret written by writeSecretFile. It
// refuses a symlink, a non-regular file and (outside Windows, where the ACL
// governs access) a file group or others can read.
func readSecretFile(path string) (string, error) {
	path = filepath.Clean(path)
	if err := checkSecretFileTarget(path); err != nil {
		return "", err
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must not be readable by group or others (chmod 600)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	v := strings.TrimSpace(string(data))
	clear(data)
	if v == "" || strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("%s must hold exactly one line, the token", path)
	}
	return v, nil
}
