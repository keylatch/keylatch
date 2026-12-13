package brokerd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// scmInspector asks the service control manager for the configuration of a
// service. A service is enrolled as "<name>.service" and has to run as its own
// virtual account, NT SERVICE\<name>: the account's SID is then the service's
// identity, and no other account can hold it. The executable is pinned by its
// content, and has to sit where only trusted accounts can change it.
type scmInspector struct{}

func (scmInspector) Inspect(_ context.Context, scope string, _ uint32, unit string) (UnitInfo, error) {
	if scope != "system" {
		return UnitInfo{}, fmt.Errorf("%s: Windows services belong to the system scope", unit)
	}
	name, ok := scmName(unit)
	if !ok {
		return UnitInfo{}, fmt.Errorf("%q is not a service name", unit)
	}
	cfg, err := queryServiceConfig(name)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("the service control manager did not describe %s: %w", name, err)
	}
	if err := checkServiceAccount(name, cfg); err != nil {
		return UnitInfo{}, err
	}
	binary := expandEnv(cfg.BinaryPathName)
	exe := commandExe(binary)
	if exe == "" {
		return UnitInfo{}, fmt.Errorf("service %s has no executable", name)
	}
	if err := checkNotWritable(exe); err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: %w", name, err)
	}
	sum, err := hashImage(exe)
	if err != nil {
		return UnitInfo{}, fmt.Errorf("service %s: read the executable: %w", name, err)
	}
	return describeService(name, cfg, binary, sum), nil
}

// queryServiceConfig reads a service's configuration with the least access the
// manager grants: the broker runs as a service account, not as an
// administrator.
func queryServiceConfig(name string) (mgr.Config, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return mgr.Config{}, err
	}
	defer func() { _ = windows.CloseServiceHandle(m) }()
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return mgr.Config{}, err
	}
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return mgr.Config{}, err
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer func() { _ = s.Close() }()
	return s.Config()
}

// checkServiceAccount refuses a service that does not run as its own virtual
// account.
func checkServiceAccount(name string, cfg mgr.Config) error {
	if want := `NT SERVICE\` + name; !strings.EqualFold(cfg.ServiceStartName, want) {
		return fmt.Errorf("service %s runs as %q; it must run as its own virtual account %s", name, cfg.ServiceStartName, want)
	}
	return nil
}

// describeService turns a service's configuration, its expanded command line
// and the SHA-256 of its executable into what an enrollment records. The digest
// covers all of them, so a change to any is a change to the service.
func describeService(name string, cfg mgr.Config, binary, exeSHA256 string) UnitInfo {
	sid := ServiceSID(name)
	h := sha256.New()
	for _, f := range []string{name, sid, cfg.ServiceStartName, binary, exeSHA256} {
		fmt.Fprintf(h, "%d:%s", len(f), f)
	}
	return UnitInfo{SID: sid, BinaryPath: binary, BinarySHA256: exeSHA256, ExecStart: binary, SHA256: hex.EncodeToString(h.Sum(nil))}
}

// expandEnv expands %NAME% references the way the manager does when it starts
// the service. A string it cannot expand is returned as it was.
func expandEnv(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	src, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return s
	}
	buf := make([]uint16, 32768)
	n, err := windows.ExpandEnvironmentStrings(src, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return s
	}
	return windows.UTF16ToString(buf[:n])
}

// fileKey identifies a file and the state it was read in: the volume and the
// index the file system gives it, which names the file whatever path reached
// it, and its size and last write.
type fileKey struct {
	volume, index uint64
	size, mtime   int64
}

// identity is the part of the key that names the file.
func (k fileKey) identity() [2]uint64 { return [2]uint64{k.volume, k.index} }

// openImage opens a file for reading and returns its key, read from the open
// handle.
func openImage(path string) (*os.File, fileKey, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the executable of an enrolled service
	if err != nil {
		return nil, fileKey{}, err
	}
	k, err := keyOf(f)
	if err != nil {
		_ = f.Close()
		return nil, fileKey{}, err
	}
	return f, k, nil
}

func keyOf(f *os.File) (fileKey, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil {
		return fileKey{}, err
	}
	return fileKey{
		volume: uint64(fi.VolumeSerialNumber),
		index:  uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow),
		size:   int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow),
		mtime:  int64(fi.LastWriteTime.HighDateTime)<<32 | int64(fi.LastWriteTime.LowDateTime),
	}, nil
}

// sameImage reports whether two paths name the same file, by the identity the
// file system gives it, so that case, 8.3 names, links and prefixes do not
// matter. A path that cannot be opened names no file the broker can vouch for.
func sameImage(a, b string) bool {
	fa, ka, err := openImage(a)
	if err != nil {
		return false
	}
	defer func() { _ = fa.Close() }()
	fb, kb, err := openImage(b)
	if err != nil {
		return false
	}
	defer func() { _ = fb.Close() }()
	return ka.identity() == kb.identity()
}

type cachedHash struct {
	key fileKey
	sum string
}

var imageHashes sync.Map

// hashImage returns the SHA-256 of the file at path. The file is opened once;
// the hash is kept for as long as the path, the file's identity, size and last
// write stay what they were, so a release does not read the executable again.
func hashImage(path string) (string, error) {
	f, key, err := openImage(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if v, ok := imageHashes.Load(path); ok {
		if c := v.(cachedHash); c.key == key {
			return c.sum, nil
		}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if after, err := keyOf(f); err != nil || after != key {
		return "", errors.New("the file changed while it was read")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	imageHashes.Store(path, cachedHash{key: key, sum: sum})
	return sum, nil
}

// checkNotWritable refuses an executable that an account other than SYSTEM,
// the Administrators and TrustedInstaller can change, or that sits in a
// directory they can change: anyone able to replace it, or to add a file the
// service loads next to it, would be released the credential.
func checkNotWritable(exe string) error {
	for _, p := range []string{exe, filepath.Dir(exe)} {
		entries, err := fileACL(p)
		if err != nil {
			return fmt.Errorf("read the access list of %s: %w", p, err)
		}
		if w := untrustedWriters(entries); len(w) > 0 {
			return fmt.Errorf("%s can be changed by %s; an enrolled service has to live where only SYSTEM, Administrators and TrustedInstaller can write", p, strings.Join(w, ", "))
		}
	}
	return nil
}

// fileACL lists the entries of a file's access list that allow access to the
// file itself. Entries that only apply to what a directory contains are left
// out, and a file with no access list at all allows everyone.
func fileACL(path string) ([]aclEntry, error) {
	sd, err := winsec.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	if acl == nil {
		return []aclEntry{{SID: "S" + "-1-1-0", Mask: 0x10000000}}, nil
	}
	const (
		accessAllowed = 0    // ACCESS_ALLOWED_ACE_TYPE
		inheritOnly   = 0x08 // INHERIT_ONLY_ACE
	)
	var out []aclEntry
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType != accessAllowed || ace.Header.AceFlags&inheritOnly != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		out = append(out, aclEntry{SID: sid.String(), Mask: uint32(ace.Mask)})
	}
	return out, nil
}
