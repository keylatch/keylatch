package configbackup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	// FormatName identifies a configuration backup in its manifest.
	FormatName = "keylatch-config-backup"
	// FormatVersion is the only manifest version this build reads and writes.
	FormatVersion = 1
	// ManifestName is the manifest's entry name inside the archive.
	ManifestName = "manifest.json"

	// legacyHeader is the first entry of the old value archives, which held
	// passphrase-sealed secret values.
	legacyHeader = "keylatch-backup/header.json"

	maxFileSize    = 4 << 20
	maxFiles       = 4096
	maxArchiveSize = 64 << 20
)

// File is one allowlisted configuration file, by its name in the archive.
type File struct {
	Name string
	Data []byte
}

// ManifestFile records one file of the archive.
type ManifestFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the archive's first entry.
type Manifest struct {
	Format          string         `json:"format"`
	FormatVersion   int            `json:"format_version"`
	KeylatchVersion string         `json:"keylatch_version"`
	CreatedAt       string         `json:"created_at"`
	Files           []ManifestFile `json:"files"`
}

// Archive is a configuration backup read back and verified.
type Archive struct {
	Manifest Manifest
	Files    []File
}

// ErrValueArchive is returned for an archive written by the old value export.
var ErrValueArchive = errors.New("this is an old backup of secret values, not a configuration backup")

// ErrFormat wraps every reason an archive is refused.
var ErrFormat = errors.New("not a valid keylatch configuration backup")

func formatErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, args...))
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Encode builds the archive bytes: manifest.json first, then each file in
// name order.
func Encode(files []File, keylatchVersion string, now time.Time) ([]byte, error) {
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	m := Manifest{
		Format:          FormatName,
		FormatVersion:   FormatVersion,
		KeylatchVersion: keylatchVersion,
		CreatedAt:       now.UTC().Format(time.RFC3339),
		Files:           make([]ManifestFile, 0, len(sorted)),
	}
	seen := map[string]bool{}
	for _, f := range sorted {
		if err := checkName(f.Name); err != nil {
			return nil, err
		}
		if seen[f.Name] {
			return nil, formatErr("duplicate entry %q", f.Name)
		}
		seen[f.Name] = true
		m.Files = append(m.Files, ManifestFile{Name: f.Name, Size: int64(len(f.Data)), SHA256: digest(f.Data)})
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	put := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Size: int64(len(data)), Mode: 0o600, ModTime: now.UTC(), Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := put(ManifestName, append(mb, '\n')); err != nil {
		return nil, err
	}
	for _, f := range sorted {
		if err := put(f.Name, f.Data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteFile writes an encoded archive to outputPath with mode 0600. It never
// replaces an existing file.
func WriteFile(outputPath string, archive []byte) error {
	f, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the output file
	if err != nil {
		return err
	}
	if _, err := f.Write(archive); err != nil {
		_ = f.Close()
		_ = os.Remove(outputPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(outputPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(outputPath)
		return err
	}
	// O_CREATE honours the umask, which can only narrow 0600; make it exact.
	return os.Chmod(outputPath, 0o600)
}

// checkName refuses an entry name that is not a clean, relative, allowlisted
// configuration path.
func checkName(name string) error {
	if name == "" || strings.Contains(name, "..") || strings.ContainsRune(name, '\\') || strings.ContainsRune(name, 0) ||
		path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
		return formatErr("entry %q is not a clean relative path", name)
	}
	if _, ok := slotFor(name); !ok {
		return formatErr("entry %q is not a file a configuration backup may hold", name)
	}
	return nil
}

// Decode reads and verifies archive bytes. It refuses old value archives,
// unknown format versions, entries outside the allowlist, traversal, links
// and other non-regular entries, duplicates, files the manifest does not
// list or lists but are missing, and any SHA-256 mismatch.
func Decode(r io.Reader) (*Archive, error) {
	tr := tar.NewReader(io.LimitReader(r, maxArchiveSize+1))
	var (
		manifest *Manifest
		files    = map[string][]byte{}
		order    []string
		total    int64
	)
	for i := 0; ; i++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, formatErr("unreadable archive: %v", err)
		}
		if h.Name == legacyHeader || strings.HasPrefix(h.Name, "keylatch-backup/") {
			return nil, ErrValueArchive
		}
		// No allowlisted name holds "..", so any entry that does is refused
		// before its name is used for anything else.
		if strings.Contains(h.Name, "..") {
			return nil, formatErr("entry %q is not a clean relative path", h.Name)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, formatErr("entry %q is not a regular file", h.Name)
		}
		if h.Size < 0 || h.Size > maxFileSize {
			return nil, formatErr("entry %q is larger than %d bytes", h.Name, maxFileSize)
		}
		if total += h.Size; total > maxArchiveSize {
			return nil, formatErr("archive is larger than %d bytes", maxArchiveSize)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxFileSize+1))
		if err != nil {
			return nil, formatErr("unreadable entry %q: %v", h.Name, err)
		}
		if i == 0 {
			if h.Name != ManifestName {
				return nil, formatErr("the first entry is %q, not %s", h.Name, ManifestName)
			}
			var m Manifest
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&m); err != nil {
				return nil, formatErr("unreadable manifest: %v", err)
			}
			if m.Format != FormatName {
				return nil, formatErr("manifest format %q is not %s", m.Format, FormatName)
			}
			if m.FormatVersion != FormatVersion {
				return nil, formatErr("format version %d is not supported by this keylatch (it reads version %d)", m.FormatVersion, FormatVersion)
			}
			manifest = &m
			continue
		}
		if err := checkName(h.Name); err != nil {
			return nil, err
		}
		if _, dup := files[h.Name]; dup {
			return nil, formatErr("duplicate entry %q", h.Name)
		}
		if len(files) >= maxFiles {
			return nil, formatErr("more than %d files", maxFiles)
		}
		files[h.Name] = data
		order = append(order, h.Name)
	}
	if manifest == nil {
		return nil, formatErr("the archive has no %s", ManifestName)
	}
	listed := map[string]bool{}
	for _, mf := range manifest.Files {
		if listed[mf.Name] {
			return nil, formatErr("the manifest lists %q twice", mf.Name)
		}
		listed[mf.Name] = true
		data, ok := files[mf.Name]
		if !ok {
			return nil, formatErr("the manifest lists %q but the archive does not hold it", mf.Name)
		}
		if int64(len(data)) != mf.Size || digest(data) != mf.SHA256 {
			return nil, formatErr("%q does not match its SHA-256 in the manifest", mf.Name)
		}
	}
	out := &Archive{Manifest: *manifest}
	for _, name := range order {
		if !listed[name] {
			return nil, formatErr("%q is not listed in the manifest", name)
		}
		out.Files = append(out.Files, File{Name: name, Data: files[name]})
	}
	return out, nil
}

// ReadFile opens and decodes the archive at p.
func ReadFile(p string) (*Archive, error) {
	f, err := os.Open(p) //nolint:gosec // G304: the operator names the archive
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return Decode(f)
}
