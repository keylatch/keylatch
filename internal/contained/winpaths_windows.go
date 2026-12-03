package contained

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// A directory a run is granted is held open from the moment it is checked until
// the grant is taken back, and compared by what it is on the disk (the volume
// and the file index) instead of by its name. A name can reach one directory
// today and another a moment later (a junction is no symbolic link to Go, a drive
// letter can be a substitute for a folder, \\?\ spells a path the parser does not
// normalize), and an access list is set on whatever the name then reaches. The
// handle names one directory for as long as it is open, which is shared for
// reading and writing and not for deletion, and the grant is made through it.

// fileKey is what a file is on the disk.
type fileKey struct{ volume, high, low uint32 }

// heldDir is a directory held open.
type heldDir struct {
	handle windows.Handle
	key    fileKey
	// final is the path of the directory as the system names it once every link,
	// junction and substitute drive on the way is resolved.
	final string
}

// holdDir opens path as a directory, following links and junctions to what they
// reach, with the access to read and change its access list. The caller is the
// account the run is for (the thread impersonates it), so the system decides
// whether it may.
func holdDir(path string) (*heldDir, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	d := &heldDir{handle: h}
	key, isDir, err := keyOf(h)
	if err != nil || !isDir {
		d.Close()
		if err == nil {
			err = errors.New("not a directory")
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	d.key = key
	if d.final, err = finalPath(h); err != nil {
		d.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}

// Close lets the directory go.
func (d *heldDir) Close() {
	if d != nil && d.handle != 0 {
		_ = windows.CloseHandle(d.handle)
		d.handle = 0
	}
}

func keyOf(h windows.Handle) (key fileKey, isDir bool, err error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fileKey{}, false, err
	}
	return fileKey{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}, info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, nil
}

// finalPath is the name the system gives the object a handle is open on, without
// the \\?\ prefix.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) //nolint:gosec // G115: a small buffer length
		if err != nil {
			return "", err
		}
		if int(n) > len(buf) {
			buf = make([]uint16, n)
			continue
		}
		return trimExtendedPrefix(windows.UTF16ToString(buf[:n])), nil
	}
}

func trimExtendedPrefix(p string) string {
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		return `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		return p[len(`\\?\`):]
	}
	return p
}

// lineageOf is the identity of a directory and of every directory above it, each
// opened as the caller does, so a junction or a mount point anywhere on the way
// is followed to what it reaches.
func lineageOf(final string) map[fileKey]bool {
	out := map[fileKey]bool{}
	for p := filepath.Clean(final); ; p = filepath.Dir(p) {
		if d, err := openForKey(p); err == nil {
			out[d] = true
		}
		if p == filepath.Dir(p) {
			return out
		}
	}
}

func openForKey(path string) (fileKey, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fileKey{}, err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fileKey{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	k, _, err := keyOf(h)
	return k, err
}

// refuseReachingHeld names why a held directory is, holds or lies below one of
// the forbidden paths. Each forbidden path is opened and compared by identity,
// and also by its name once resolved, for one that cannot be opened.
func refuseReachingHeld(d *heldDir, forbidden []string) string {
	above := lineageOf(d.final)
	for _, f := range forbidden {
		if f == "" {
			continue
		}
		reached := false
		if k, err := openForKey(f); err == nil {
			reached = above[k]
			if !reached {
				if hf, err := holdForCompare(f); err == nil {
					reached = lineageOf(hf)[d.key]
				}
			}
		}
		if !reached {
			clean := filepath.Clean(trimExtendedPrefix(f))
			reached = windowsWithin(d.final, clean) || windowsWithin(clean, d.final)
		}
		if reached {
			return fmt.Sprintf("%s is not available to contained runs (it reaches %s)", d.final, f)
		}
	}
	return ""
}

// holdForCompare is the resolved path of f.
func holdForCompare(f string) (string, error) {
	p, err := windows.UTF16PtrFromString(f)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return finalPath(h)
}

// ownerOf is the owner SID of a held directory.
func (d *heldDir) ownerOf() (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(d.handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	return owner, err
}

// grantHeld grants or revokes the AppContainer's access to a held directory and
// what is below it, through the handle, never through a name.
func grantHeld(d *heldDir, sid *windows.SID, write bool, mode windows.ACCESS_MODE) error {
	sd, err := windows.GetSecurityInfo(d.handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	merged, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{containerAccess(sid, write, mode)}, dacl)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(d.handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, merged, nil)
}
