package brokerd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/version"
)

// A broker service runs the keylatch and keylatchd programs as root or as its
// service account, so they must sit where only the administrator can change them.
// A program that a user-owned package manager installed (Homebrew, Scoop) does
// not: setup copies it into the system location first, byte for byte, and the
// service definition names the copy.
//
// What this does and does not add. Sudo (or an elevated prompt) already runs the
// running keylatch as root, and the keylatchd beside it sits in the same
// user-writable folder, so whoever can alter keylatchd can alter keylatch and
// already gets root for the length of the setup. Copying gives that nobody a new
// capability. What it ends is the persistent part: a service that goes on running
// a program from a folder a user can write to. As defence in depth, the copy of
// keylatchd is run with --version from the root-owned file just written, and the
// install stops unless it reports the version of the running keylatch.

// maxProgramSize bounds what a program copy reads into memory.
const maxProgramSize = 1 << 30

// copyMarker is the file that records which programs setup copied into a
// directory, one name to a line, so a purge removes exactly those and never a
// package's own programs.
const copyMarker = ".copied-by-keylatch-setup"

// versionProbeTimeout is how long a copied program may take to report its version.
var versionProbeTimeout = 10 * time.Second

// runningVersion is the version of the keylatch that runs the install.
var runningVersion = func() string { return version.Version }

// afterProgramCheck is called between the check of a source and its opening; tests
// swap the file there.
var afterProgramCheck = func(string) {}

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
// refused, and so is a file that is not the one that was checked: the open does
// not follow a link, and the open file must be the one lstat reported.
func readProgram(path string) (programImage, error) {
	f, resolved, err := openRegular(path)
	if err != nil {
		return programImage{}, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxProgramSize+1))
	if err != nil {
		return programImage{}, fmt.Errorf("read %s: %w", resolved, err)
	}
	if len(data) > maxProgramSize {
		return programImage{}, fmt.Errorf("%s is larger than %d bytes", resolved, maxProgramSize)
	}
	return programImage{from: resolved, data: data, sum: sha256.Sum256(data)}, nil
}

// openRegular resolves path, looks at it before it is opened (so a pipe is never
// opened), opens it without following a link at its name, and checks that the
// open file is the one that was looked at.
func openRegular(path string) (*os.File, string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve %s: %w", path, err)
	}
	before, err := os.Lstat(resolved)
	if err != nil || !before.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%s is not a regular file", resolved)
	}
	afterProgramCheck(resolved)
	f, err := openProgram(resolved)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", resolved, err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = f.Close()
		return nil, "", fmt.Errorf("%s is not the regular file that was checked", resolved)
	}
	return f, resolved, nil
}

// systemCopier writes programs into a directory only the administrator can change.
type systemCopier struct {
	// ownFile gives the open new file to the system (root and wheel, or SYSTEM and
	// the Administrators) with the mode, before it is closed and renamed into place.
	ownFile func(f *os.File, mode os.FileMode) error
	// ownDir gives a directory to the system with mode 0755 or its DACL equivalent.
	ownDir func(path string) error
	// write puts the bytes in the new file; nil writes them plainly. Tests replace it.
	write func(f *os.File, data []byte) error
}

// ensureDir makes dir when it is missing and gives it to the system. A directory
// that exists is left as it is, unless reown says it is the installer's own, in
// which case its owner and mode are set again.
func (c systemCopier) ensureDir(dir string, reown bool) error {
	info, err := os.Stat(dir)
	switch {
	case err == nil && !info.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	case err == nil && !reown:
		return nil
	case err != nil:
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: a system directory of programs, world-readable by design
			return err
		}
	}
	return c.ownDir(dir)
}

// put writes img to dest: a new file in dest's directory (created exclusively),
// given to the system through its open descriptor, synced, renamed over dest, then
// read back and compared with the digest of the source bytes. A copy that does not
// read back as the source is removed and refused.
func (c systemCopier) put(dest string, img programImage, mode os.FileMode) error {
	dir, base := filepath.Dir(dest), filepath.Base(dest)
	var tag [8]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+base+".new-"+hex.EncodeToString(tag[:]))
	f, err := createProgramFile(tmp)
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
	if werr == nil {
		werr = c.ownFile(f, mode)
	}
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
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
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), "."+filepath.Base(dest)+".old-*"))
	for _, p := range old {
		_ = os.Remove(p)
	}
}

// checkProgramVersion runs the program at path with --version and fails unless it
// reports the version of the running keylatch. A development build is not compared.
// The program is the root-owned copy, never the source it came from.
func checkProgramVersion(ctx context.Context, run Runner, path string) error {
	want := runningVersion()
	if brokerapi.IsDev(want) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, versionProbeTimeout)
	defer cancel()
	out, err := run.Run(ctx, nil, path, "--version")
	if err != nil {
		return fmt.Errorf("%s did not report its version: %w", path, err)
	}
	got := strings.TrimSpace(string(out))
	for _, f := range strings.FieldsFunc(got, func(r rune) bool { return r == ' ' || r == '(' || r == ')' || r == ',' }) {
		if strings.TrimPrefix(f, "v") == want {
			return nil
		}
	}
	return fmt.Errorf("the keylatchd beside this keylatch reports %q, but this keylatch is %s: install matching programs, then run setup again", got, want)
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

// writeCopyMarker records in dir which programs setup copied there. The marker is
// written to a new file and renamed into place, so a link planted at its name is
// replaced and never followed.
func (c systemCopier) writeCopyMarker(dir string, names []string) error {
	body := "# These programs were copied here by 'keylatch setup broker'.\n" + strings.Join(names, "\n") + "\n"
	data := []byte(body)
	return c.put(filepath.Join(dir, copyMarker), programImage{from: "the copy marker", data: data, sum: sha256.Sum256(data)}, 0o644)
}

// readCopyMarker returns the programs the marker in dir lists, of those allowed,
// and whether the marker is there. Names it lists that are not allowed are ignored:
// the marker never names a path.
func readCopyMarker(dir string, allowed []string) ([]string, bool) {
	info, err := os.Lstat(filepath.Join(dir, copyMarker))
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	body, err := os.ReadFile(filepath.Join(dir, copyMarker)) //nolint:gosec // G304: a fixed name in the installer's directory
	if err != nil {
		return nil, true
	}
	var names []string
	for _, l := range strings.Split(string(body), "\n") {
		if l = strings.TrimSpace(l); slices.Contains(allowed, l) && !slices.Contains(names, l) {
			names = append(names, l)
		}
	}
	return names, true
}

// removeCopies removes the programs the marker in dir lists, of those allowed
// (the ones directly in dir), the files a replace left beside them, the marker, and
// the directory when nothing else is left in it. A directory without the marker
// holds a package's programs and is left alone.
//
// Windows does not delete a program that is running, such as the keylatch.exe
// that runs the purge. Such a program is renamed aside, so a new install can
// write its name again, and the system deletes it, and then the directory, at the
// next restart. atRestart names the programs left for the restart.
func removeCopies(dir string, allowed []string) (atRestart []string, err error) {
	names, ok := readCopyMarker(dir, allowed)
	if !ok {
		return nil, nil
	}
	var errs []error
	for _, n := range names {
		if strings.Contains(n, "/") {
			continue
		}
		for _, pattern := range []string{"." + n + ".new-*", "." + n + ".old-*", "." + n + ".gone-*"} {
			stray, _ := filepath.Glob(filepath.Join(dir, pattern))
			for _, p := range stray {
				_ = os.Remove(p)
			}
		}
		path := filepath.Join(dir, n)
		rerr := removeProgram(path)
		switch {
		case rerr == nil || errors.Is(rerr, os.ErrNotExist):
		case deleteAtRestart != nil && setAsideUntilRestart(path) == nil:
			atRestart = append(atRestart, n)
		default:
			errs = append(errs, rerr)
		}
	}
	if len(errs) > 0 {
		return atRestart, errors.Join(errs...)
	}
	if err := os.Remove(filepath.Join(dir, copyMarker)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return atRestart, err
	}
	if len(atRestart) > 0 {
		// The directory still holds the programs set aside; it is deleted after
		// them, and only if it is empty by then.
		return atRestart, deleteAtRestart(dir)
	}
	if err := os.Remove(dir); err != nil && present(dir) {
		if rest, _ := os.ReadDir(dir); len(rest) == 0 {
			return nil, err
		}
	}
	return nil, nil
}

// removeProgram deletes a copied program; a test stands in a host that refuses
// to delete a running one.
var removeProgram = os.Remove

// setAsideUntilRestart renames path to a new name beside it and has the system
// delete that file at the next restart.
func setAsideUntilRestart(path string) error {
	var tag [8]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return err
	}
	aside := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".gone-"+hex.EncodeToString(tag[:]))
	if err := os.Rename(path, aside); err != nil {
		return err
	}
	if err := deleteAtRestart(aside); err != nil {
		_ = os.Rename(aside, path)
		return err
	}
	return nil
}
