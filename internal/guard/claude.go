package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/harness/sandbox"
	"github.com/keylatch/keylatch/internal/paths"
)

// ClaudeChange is the outcome of installing the guard into one Claude Code
// settings file.
type ClaudeChange struct {
	// Path is the settings file.
	Path string
	// Changed is true when the file was (or, in a dry run, would be) rewritten.
	Changed bool
	// Diff is a unified diff of the change, set when Changed.
	Diff string
	// Backup is the copy of the previous file written before the change.
	Backup string
}

// ClaudeSettingsPaths lists the settings files an install writes: the project's
// when ProjectDir is set, otherwise ~/.claude, $CLAUDE_CONFIG_DIR when set, and
// every ConfigDirs entry.
func ClaudeSettingsPaths(opts InstallOpts) ([]string, error) {
	d, _ := harness.Lookup(string(AgentClaudeCode))
	if opts.ProjectDir != "" {
		return []string{d.Layout(harness.Env{Project: opts.ProjectDir}).Hook}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("install-guard: cannot determine home directory: %w", err)
	}
	defaultDir := d.Dir(harness.Env{Home: home, Getenv: func(string) string { return "" }})
	dirs := append([]string{defaultDir, d.Dir(harness.Env{Home: home})}, opts.ConfigDirs...)
	seen := map[string]bool{}
	var out []string
	for _, dir := range dirs {
		if dir = strings.TrimSpace(dir); dir == "" {
			continue
		}
		p := filepath.Join(filepath.Clean(dir), filepath.FromSlash(d.Hook.File))
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// claudeCommand is the hook command line: the absolute Keylatch binary, quoted
// so a path with a space survives the harness's shell.
func claudeCommand(opts InstallOpts) (string, error) {
	bin := opts.KeylatchPath
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("install-guard: cannot locate the keylatch binary: %w", err)
		}
		bin = exe
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		return "", fmt.Errorf("install-guard: cannot resolve the keylatch binary path: %w", err)
	}
	if runtime.GOOS == "windows" {
		bin = filepath.ToSlash(bin)
	}
	return quoteArg(bin) + claudeGuardSuffix, nil
}

// InstallClaudeCode merges the guard hook into every Claude Code settings file
// named by ClaudeSettingsPaths. Existing keys and hooks are kept. Before a
// file that exists is rewritten its previous content is saved next to it as
// settings.json.keylatch.bak. With DryRun nothing is written and each change
// carries its diff.
func InstallClaudeCode(opts InstallOpts) ([]ClaudeChange, error) {
	paths, err := ClaudeSettingsPaths(opts)
	if err != nil {
		return nil, err
	}
	command, err := claudeCommand(opts)
	if err != nil {
		return nil, err
	}
	changes := make([]ClaudeChange, 0, len(paths))
	for _, path := range paths {
		change, err := installClaudeFile(path, command, opts)
		if err != nil {
			return changes, err
		}
		changes = append(changes, change)
	}
	return changes, nil
}

func installClaudeFile(path, command string, opts InstallOpts) (ClaudeChange, error) {
	change := ClaudeChange{Path: path}
	before, err := os.ReadFile(path) //nolint:gosec // G304: the agent's own settings file
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return change, fmt.Errorf("install-guard: read settings %q: %w", path, err)
	}
	settings, err := loadSettings(path)
	if err != nil {
		return change, err
	}
	changed := false
	if !opts.HookOff {
		if changed, err = mergeClaudeGuard(settings, command, opts.Upgrade); err != nil {
			return change, fmt.Errorf("install-guard: %s: %w", path, err)
		}
	}
	if opts.Sandbox {
		hardened, err := sandbox.HardenClaudeSettings(settings, opts.SocketPaths)
		if err != nil {
			return change, fmt.Errorf("install-guard: %s: %w", path, err)
		}
		changed = changed || hardened
	}
	var added sandbox.StateDenies
	if !opts.NoDenyState {
		var denied bool
		if added, denied, err = denyState(path, settings, opts); err != nil {
			return change, err
		}
		changed = changed || denied
	}
	if !opts.DryRun {
		if err := recordStateDenies(path, added); err != nil {
			return change, err
		}
		if added.Adopted > 0 {
			fmt.Fprintf(os.Stderr, "adopted %d existing entries in %s; uninstall will remove them\n", added.Adopted, path)
		}
	}
	if !changed {
		return change, nil
	}
	after, err := encodeSettings(settings)
	if err != nil {
		return change, err
	}
	change.Changed, change.Diff = true, unifiedDiff(path, before, after)
	if opts.DryRun {
		return change, nil
	}
	if exists {
		change.Backup = path + ".keylatch.bak"
		if err := os.WriteFile(change.Backup, before, 0o600); err != nil {
			return change, fmt.Errorf("install-guard: write backup %q: %w", change.Backup, err)
		}
	}
	return change, saveSettings(path, settings)
}

// stateDenyPaths are the paths the install denies. A project file can be
// committed, so it gets only the home-relative forms, never an absolute path
// under this user's home.
func stateDenyPaths(opts InstallOpts) []string {
	all := paths.SandboxReadDenies(os.Getenv)
	if opts.ProjectDir == "" {
		return all
	}
	return slices.DeleteFunc(all, func(p string) bool { return !strings.HasPrefix(p, "~/") })
}

// denyState merges the state denies into settings. A corrupt record is never
// overwritten: the denies are then left out and a warning says so.
func denyState(path string, settings map[string]any, opts InstallOpts) (sandbox.StateDenies, bool, error) {
	if _, st := readDenyRecord(path); st == recordCorrupt {
		warnCorruptRecord(path)
		return sandbox.StateDenies{}, false, nil
	}
	added, changed, err := sandbox.DenyStateRead(settings, stateDenyPaths(opts), runtime.GOOS, opts.Upgrade)
	if err != nil {
		return added, false, fmt.Errorf("install-guard: %s: %w", path, err)
	}
	return added, changed, nil
}

// denyRecordPath is the sidecar that lists the state denies an install added to
// a settings file, so an uninstall removes those and nothing the user wrote.
func denyRecordPath(settingsPath string) string { return settingsPath + ".keylatch.denies.json" }

type recordState int

const (
	recordMissing recordState = iota
	recordOK
	recordCorrupt
)

func warnCorruptRecord(settingsPath string) {
	fmt.Fprintf(os.Stderr, "warning: %s is unreadable; the state read denies in %s were left as they are\n", denyRecordPath(settingsPath), settingsPath)
}

func readDenyRecord(settingsPath string) (rec sandbox.StateDenies, st recordState) {
	data, err := os.ReadFile(denyRecordPath(settingsPath)) //nolint:gosec // G304: beside the agent's own settings file
	if os.IsNotExist(err) {
		return rec, recordMissing
	}
	if err != nil || json.Unmarshal(data, &rec) != nil {
		return sandbox.StateDenies{}, recordCorrupt
	}
	return rec, recordOK
}

// recordStateDenies merges added into the sidecar of settingsPath, atomically.
// It runs before the settings are saved, so a recorded entry may not have been
// written yet; removing an entry that is absent is harmless.
func recordStateDenies(settingsPath string, added sandbox.StateDenies) error {
	if added.Empty() {
		return nil
	}
	rec, st := readDenyRecord(settingsPath)
	if st == recordCorrupt {
		return nil
	}
	for _, p := range added.DenyRead {
		if !slices.Contains(rec.DenyRead, p) {
			rec.DenyRead = append(rec.DenyRead, p)
		}
	}
	for _, r := range added.Deny {
		if !slices.Contains(rec.Deny, r) {
			rec.Deny = append(rec.Deny, r)
		}
	}
	data, err := json.MarshalIndent(rec, "", " ")
	if err != nil {
		return fmt.Errorf("install-guard: marshal deny record: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		return fmt.Errorf("install-guard: write deny record: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(settingsPath), ".keylatch-denies-*")
	if err != nil {
		return fmt.Errorf("install-guard: write deny record: %w", err)
	}
	_, werr := tmp.Write(append(data, '\n'))
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("install-guard: write deny record: %w", err)
	}
	if err := os.Rename(tmp.Name(), denyRecordPath(settingsPath)); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("install-guard: write deny record: %w", err)
	}
	return nil
}

func encodeSettings(settings map[string]any) ([]byte, error) {
	data, err := json.MarshalIndent(settings, "", " ")
	if err != nil {
		return nil, fmt.Errorf("install-guard: marshal settings: %w", err)
	}
	return append(data, '\n'), nil
}

// uninstallClaudeCode removes the guard entries, the current Go guard and the
// script guards of earlier versions, from every settings file, and the state
// denies the install recorded.
func uninstallClaudeCode(opts InstallOpts) (string, bool, error) {
	paths, err := ClaudeSettingsPaths(opts)
	if err != nil {
		return "", false, err
	}
	removed := false
	for _, path := range paths {
		if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
			if !opts.DryRun {
				_ = os.Remove(denyRecordPath(path)) // an orphan: its settings file is gone
			}
			continue
		}
		settings, err := loadSettings(path)
		if err != nil {
			return "", false, err
		}
		did := false
		if !opts.HookOff {
			_, did = pruneHooks(settings, func(cmd string) bool { return isCurrentGuard(cmd) || isLegacyGuard(cmd) })
		}
		dropped, err := removeStateDenies(path, settings)
		if err != nil {
			return "", false, err
		}
		did = did || dropped
		if opts.Sandbox {
			dropped, err := sandbox.RemoveClaudeSockets(settings, opts.SocketPaths)
			if err != nil {
				return "", false, fmt.Errorf("install-guard: %s: %w", path, err)
			}
			did = did || dropped
		}
		if !did {
			continue
		}
		removed = true
		if opts.DryRun {
			continue
		}
		if err := saveSettings(path, settings); err != nil {
			return "", false, err
		}
		if dropped {
			if err := os.Remove(denyRecordPath(path)); err != nil && !os.IsNotExist(err) {
				return "", false, fmt.Errorf("install-guard: remove deny record: %w", err)
			}
		}
	}
	return paths[0], removed, nil
}

// removeStateDenies takes the entries the install recorded out of settings. A
// missing or corrupt record removes nothing and warns. The record itself is
// deleted by the caller after the settings are saved.
func removeStateDenies(path string, settings map[string]any) (bool, error) {
	rec, st := readDenyRecord(path)
	switch st {
	case recordCorrupt:
		warnCorruptRecord(path)
		return false, nil
	case recordMissing:
		if hasStateDenyKeys(settings) {
			fmt.Fprintf(os.Stderr, "warning: no record of state read denies for %s; any entries in it were left in place\n", path)
		}
		return false, nil
	}
	dropped, err := sandbox.RemoveStateDenies(settings, rec)
	if err != nil {
		return false, fmt.Errorf("install-guard: %s: %w", path, err)
	}
	return dropped, nil
}

func hasStateDenyKeys(settings map[string]any) bool {
	box, _ := settings["sandbox"].(map[string]any)
	fs, _ := box["filesystem"].(map[string]any)
	perms, _ := settings["permissions"].(map[string]any)
	return fs["denyRead"] != nil || perms["deny"] != nil
}
