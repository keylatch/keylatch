//go:build unix

package brokerd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// hostFiles reads the real file system for the macOS service inspector.
type hostFiles struct{ hashes sync.Map }

type hashKey struct {
	path      string
	dev, ino  uint64
	size, mod int64
}

func (*hostFiles) Stat(path string) (macStat, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return macStat{}, err
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return macStat{}, errors.New("the file system reports no owner")
	}
	return macStat{UID: sys.Uid, GID: sys.Gid, Mode: fi.Mode()}, nil
}

func (*hostFiles) Resolve(path string) (string, error) { return filepath.EvalSymlinks(path) }

func (*hostFiles) Head(path string, n int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the program of an enrolled service
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	buf := make([]byte, n)
	got, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:got], nil
}

func (*hostFiles) Read(path string, max int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a LaunchDaemon property list
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errors.New("the file is too large")
	}
	return b, nil
}

// Hash returns the SHA-256 of the file's content. The file is opened once; a
// digest is kept for as long as the path, the file's identity, size and last
// write stay what they were, so a release does not read the program again.
func (h *hostFiles) Hash(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the program of an enrolled service
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // read-only
	key, err := statKey(path, f)
	if err != nil {
		return "", err
	}
	if v, ok := h.hashes.Load(path); ok {
		if c := v.(cachedFileHash); c.key == key {
			return c.sum, nil
		}
	}
	d := sha256.New()
	if _, err := io.Copy(d, f); err != nil {
		return "", err
	}
	if after, err := statKey(path, f); err != nil || after != key {
		return "", errors.New("the file changed while it was read")
	}
	sum := hex.EncodeToString(d.Sum(nil))
	h.hashes.Store(path, cachedFileHash{key: key, sum: sum})
	return sum, nil
}

type cachedFileHash struct {
	key hashKey
	sum string
}

func statKey(path string, f *os.File) (hashKey, error) {
	fi, err := f.Stat()
	if err != nil {
		return hashKey{}, err
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return hashKey{}, errors.New("the file system reports no identity")
	}
	return hashKey{path: path, dev: uint64(sys.Dev), ino: sys.Ino, size: fi.Size(), mod: fi.ModTime().UnixNano()}, nil //nolint:gosec // G115: device numbers fit
}
