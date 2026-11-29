// Package configbackup backs up and restores keylatch's own configuration:
// what is proxied and routed, and the rules around it. It never holds a
// secret value (those live in the user's vault), keylatch's own key
// material, vault access credentials, sessions or the audit log.
//
// What goes into a backup is an explicit allowlist (the slots below). A file
// that is not on it is never read, so a new kind of state stays out of
// backups until someone adds it here on purpose.
package configbackup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/keylatch/keylatch/internal/paths"
)

// slotKind says how a slot maps to disk.
type slotKind int

const (
	// slotFile is one file.
	slotFile slotKind = iota
	// slotDir is a flat directory of files with an allowed extension. A
	// restore makes the directory hold exactly the backed-up files.
	slotDir
)

// slot is one allowlisted piece of configuration.
type slot struct {
	// Name is the entry name (slotFile) or the directory prefix (slotDir)
	// inside the archive.
	Name string
	Kind slotKind
	// Exts are the file extensions a slotDir holds.
	Exts []string
	// What describes the slot for `backup --json`, the docs and the PR.
	What string
	// sanitize rewrites a file's content before it enters a backup, removing
	// what must not leave the machine. nil keeps the bytes.
	sanitize func([]byte) ([]byte, error)
	// validate checks a file read back from an archive before restore
	// writes anything. nil accepts any content that passed the hash check.
	validate func(name string, data []byte) error
}

// Slot names inside the archive.
const (
	SlotConfig        = "config.json"
	SlotPolicyDir     = "policy.d"
	SlotGrants        = "grants.json"
	SlotCustomSecrets = "custom-secrets.json"
	SlotTemplatesDir  = "templates/providers"
	SlotRules         = "policy.json"
	SlotGateway       = "gateway/config.json"
	SlotActors        = "actors.json"
)

// slots is the allowlist, in archive order.
var slots = []slot{
	{Name: SlotConfig, Kind: slotFile, What: "keylatch settings: backend choice and its non-secret options, connection proxy and mint policies, gateway, audit, UI and CI trust settings (credential references removed)",
		sanitize: sanitizeConfig, validate: validateJSONObject},
	{Name: SlotRules, Kind: slotFile, What: "policy rules (keylatch policy allow and remove)", validate: validateJSONArrayOrObject},
	{Name: SlotPolicyDir, Kind: slotDir, Exts: []string{".json"}, What: "connection policy documents (what each caller may do with each connection)",
		validate: validatePolicyDocument},
	{Name: SlotGrants, Kind: slotFile, What: "capability grants issued to callers", validate: validateJSONArrayOrObject},
	{Name: SlotCustomSecrets, Kind: slotFile, What: "custom secret registrations: names, hosts, paths, methods, injection and reference scheme (never the value; pending agent proposals removed)",
		sanitize: sanitizeCustomSecrets, validate: validateJSONObject},
	{Name: SlotTemplatesDir, Kind: slotDir, Exts: []string{".yaml", ".yml", ".json"}, What: "provider templates you added"},
	{Name: SlotGateway, Kind: slotFile, What: "gateway service settings (bind address and mode)", validate: validateJSONObject},
	{Name: SlotActors, Kind: slotFile, What: "named actors that policy and grants refer to", validate: validateJSONArrayOrObject},
}

// slotFor returns the slot an archive entry name belongs to.
func slotFor(name string) (slot, bool) {
	for _, s := range slots {
		switch s.Kind {
		case slotFile:
			if name == s.Name {
				return s, true
			}
		case slotDir:
			dir, base := path.Split(name)
			if dir == s.Name+"/" && validDirEntry(base, s.Exts) {
				return s, true
			}
		}
	}
	return slot{}, false
}

func validDirEntry(base string, exts []string) bool {
	if base == "" || strings.HasPrefix(base, ".") || strings.Contains(base, "..") || strings.ContainsAny(base, `/\`) {
		return false
	}
	for _, e := range exts {
		if strings.HasSuffix(base, e) && len(base) > len(e) {
			return true
		}
	}
	return false
}

// Layout is where one installation keeps each slot on disk.
type Layout struct {
	// ConfigDir is keylatch's configuration directory.
	ConfigDir string
	// Paths maps each slot name to its file or directory on disk.
	Paths map[string]string
}

// LayoutFor resolves every slot with the same path helpers the rest of
// keylatch uses, so an override such as KEYLATCH_POLICY_PATH moves the slot
// too.
func LayoutFor(env paths.Lookup) Layout {
	return Layout{
		ConfigDir: paths.ConfigDir(env),
		Paths: map[string]string{
			SlotConfig:        paths.Config(env),
			SlotPolicyDir:     paths.PolicyDir(env),
			SlotGrants:        paths.Grants(env),
			SlotCustomSecrets: paths.CustomSecrets(env),
			SlotTemplatesDir:  filepath.Join(paths.ConfigDir(env), "templates", "providers"),
			SlotGateway:       paths.GatewayConfig(env),
			SlotRules:         paths.Policy(env),
			SlotActors:        paths.Actors(env),
		},
	}
}

// diskPath is where an archive entry lives in this layout.
func (l Layout) diskPath(name string) (string, error) {
	s, ok := slotFor(name)
	if !ok {
		return "", formatErr("entry %q is not a file a configuration backup may hold", name)
	}
	root, ok := l.Paths[s.Name]
	if !ok || root == "" {
		return "", fmt.Errorf("no location for %s in this installation", s.Name)
	}
	if s.Kind == slotFile {
		return root, nil
	}
	base := path.Base(name)
	if strings.Contains(base, "..") || !validDirEntry(base, s.Exts) {
		return "", formatErr("entry %q is not a clean relative path", name)
	}
	target := filepath.Join(root, base)
	// The target must stay a direct child of the slot directory.
	if rel, err := filepath.Rel(root, target); err != nil || rel != base {
		return "", formatErr("entry %q resolves outside %s", name, s.Name)
	}
	return target, nil
}

// SlotInfo describes one allowlisted slot.
type SlotInfo struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	What string `json:"what"`
}

// Allowlist lists every slot a backup may hold, in archive order.
func Allowlist() []SlotInfo {
	out := make([]SlotInfo, len(slots))
	for i, s := range slots {
		out[i] = SlotInfo{Name: s.Name, Dir: s.Kind == slotDir, What: s.What}
	}
	return out
}

// Collect reads every allowlisted file that exists in l and returns it as it
// will be stored, sanitized. Nothing outside the allowlist is opened.
func Collect(l Layout) ([]File, error) {
	var out []File
	for _, s := range slots {
		root := l.Paths[s.Name]
		if root == "" {
			continue
		}
		switch s.Kind {
		case slotFile:
			f, ok, err := readSlotFile(s, s.Name, root)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, f)
			}
		case slotDir:
			entries, err := os.ReadDir(root)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", s.Name, err)
			}
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.Type().IsRegular() && validDirEntry(e.Name(), s.Exts) {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, n := range names {
				f, ok, err := readSlotFile(s, s.Name+"/"+n, filepath.Join(root, n))
				if err != nil {
					return nil, err
				}
				if ok {
					out = append(out, f)
				}
			}
		}
	}
	return out, nil
}

func readSlotFile(s slot, name, p string) (File, bool, error) {
	info, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return File{}, false, nil
	}
	if err != nil {
		return File{}, false, fmt.Errorf("read %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return File{}, false, fmt.Errorf("read %s: %s is not a regular file", name, p)
	}
	if info.Size() > maxFileSize {
		return File{}, false, fmt.Errorf("read %s: larger than %d bytes", name, maxFileSize)
	}
	data, err := os.ReadFile(p) //nolint:gosec // G304: p is an allowlisted keylatch config path
	if err != nil {
		return File{}, false, fmt.Errorf("read %s: %w", name, err)
	}
	if s.sanitize != nil {
		if data, err = s.sanitize(data); err != nil {
			return File{}, false, fmt.Errorf("read %s: %w", name, err)
		}
	}
	return File{Name: name, Data: data}, true, nil
}
