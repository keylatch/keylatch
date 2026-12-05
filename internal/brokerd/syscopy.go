package brokerd

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A broker service runs the keylatch and keylatchd programs as root or as its
// service account, so they must sit where only the administrator can change them.
// A program that a user-owned package manager installed (Homebrew, Scoop) does
// not: setup copies it into the system location first, byte for byte, and the
// service definition names the copy.

// maxProgramSize bounds what a program copy reads into memory.
const maxProgramSize = 1 << 30

// copyMarker is the file that says setup made the copies in a directory, so a
// purge removes only what it made and never a package's own programs.
const copyMarker = ".copied-by-keylatch-setup"

// programImage is a program read once: its bytes and their digest. Every later
// step uses these bytes and never opens the source again, which a user who can
// write it could swap in the meantime.
type programImage struct {
	from string
	data []byte
	sum  [sha256.Size]byte
}

// readProgram reads the regular file path names, following links, into memory
// and hashes exactly those bytes. A path that does not end at a regular file is
// refused.
func readProgram(path string) (programImage, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return programImage{}, fmt.Errorf("resolve %s: %w", path, err)
	}
	// The file is looked at before it is opened, so a pipe is never opened.
	if info, err := os.Lstat(resolved); err != nil || !info.Mode().IsRegular() {
		return programImage{}, fmt.Errorf("%s is not a regular file", resolved)
	}
	f, err := os.Open(resolved) //nolint:gosec // G304: the running program or the one beside it
	if err != nil {
		return programImage{}, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return programImage{}, fmt.Errorf("%s is not a regular file", resolved)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProgramSize+1))
	if err != nil {
		return programImage{}, fmt.Errorf("read %s: %w", resolved, err)
	}
	if len(data) > maxProgramSize {
		return programImage{}, fmt.Errorf("%s is larger than %d bytes", resolved, maxProgramSize)
	}
	return programImage{from: resolved, data: data, sum: sha256.Sum256(data)}, nil
}

// systemCopier writes programs into a directory only the administrator can change.
type systemCopier struct {
	// own gives a file or directory to the system (root and wheel, or SYSTEM and the
	// Administrators) with mode 0755 or its DACL equivalent.
	own func(path string) error
	// write puts the bytes in the new file; nil writes them plainly. Tests replace it.
	write func(f *os.File, data []byte) error
}

// ensureDir makes dir when it is missing and gives it to the system. A directory
// that exists is left as it is: its owner and mode are the host's.
func (c systemCopier) ensureDir(dir string) error {
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: a system directory of programs, world-readable by design
		return err
	}
	return c.own(dir)
}

// put writes img to dest: a new file in dest's directory (created exclusively),
// synced, given to the system, renamed over dest, then read back and compared with
// the digest of the source bytes. A copy that does not read back as the source is
// removed and refused.
func (c systemCopier) put(dest string, img programImage) error {
	dir := filepath.Dir(dest)
	if err := c.ensureDir(dir); err != nil {
		return fmt.Errorf("make %s: %w", dir, err)
	}
	var tag [8]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(dest)+".new-"+hex.EncodeToString(tag[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a new name in the system directory
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	write := c.write
	if write == nil {
		write = func(f *os.File, data []byte) error { _, err := f.Write(data); return err }
	}
	werr := write(f, img.data)
	if werr == nil {
		werr = f.Sync()
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := c.own(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("give %s to the system: %w", tmp, err)
	}
	removeStaleCopies(dest)
	if err := replaceProgram(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", dest, err)
	}
	if info, err := os.Lstat(dest); err != nil || !info.Mode().IsRegular() {
		_ = os.Remove(dest)
		return fmt.Errorf("%s is not a regular file after the copy", dest)
	}
	back, err := os.ReadFile(dest) //nolint:gosec // G304: the file just written
	if err != nil || sha256.Sum256(back) != img.sum {
		_ = os.Remove(dest)
		return fmt.Errorf("%s does not read back as %s (sha256 %s): it was removed", dest, img.from, hex.EncodeToString(img.sum[:]))
	}
	return nil
}

// removeStaleCopies removes the files an earlier replace set aside, which could
// not be removed while the program ran. Best effort.
func removeStaleCopies(dest string) {
	old, _ := filepath.Glob(dest + ".old-*")
	for _, p := range old {
		_ = os.Remove(p)
	}
}

// findBeside returns name in the directory of the resolved program or of the path
// it was started by, which differ when the program is run through a link.
func findBeside(name string, started, resolved string) (string, error) {
	for _, dir := range []string{filepath.Dir(resolved), filepath.Dir(started)} {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed next to %s", name, filepath.Base(started))
}

// sameProgram reports that the file the running program resolves to is the
// regular file at target, not a link to it.
func sameProgram(resolved, target string) bool {
	ti, err := os.Lstat(target)
	if err != nil || !ti.Mode().IsRegular() {
		return false
	}
	ri, err := os.Stat(resolved)
	return err == nil && os.SameFile(ti, ri)
}

// writeCopyMarker records that setup made the copies in dir.
func writeCopyMarker(dir string) error {
	return os.WriteFile(filepath.Join(dir, copyMarker), []byte("These programs were copied here by 'keylatch setup broker'.\n"), 0o644) //nolint:gosec // G306: a world-readable note in a system directory
}

// hasCopyMarker reports that setup made the copies in dir.
func hasCopyMarker(dir string) bool { return present(filepath.Join(dir, copyMarker)) }

// removeCopies removes the named programs that setup copied into dir, and the
// marker, and the directory when nothing else is left in it. A directory without
// the marker holds a package's programs and is left alone.
func removeCopies(dir string, names ...string) error {
	if !hasCopyMarker(dir) {
		return nil
	}
	var errs []error
	for _, n := range names {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if n := e.Name(); strings.Contains(n, ".new-") || strings.Contains(n, ".old-") {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
	if err := os.Remove(filepath.Join(dir, copyMarker)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(dir); err != nil && present(dir) {
		if rest, _ := os.ReadDir(dir); len(rest) == 0 {
			return err
		}
	}
	return nil
}
