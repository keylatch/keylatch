package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// wrapperMarker identifies a file Keylatch wrote to start a harness through
// `run --agent`. Resolution skips such files, so a wrapper never finds itself.
const wrapperMarker = "keylatch-agent-wrapper"

const (
	profileBegin = "# >>> keylatch agent: %s >>>"
	profileEnd   = "# <<< keylatch agent: %s <<<"
)

func agentRecordFile(env llmcontext.Lookup) string {
	return filepath.Join(paths.ConfigDir(env), "agents.json")
}

func readAgentRecord(env llmcontext.Lookup) map[string]string {
	rec := map[string]string{}
	if data, err := os.ReadFile(agentRecordFile(env)); err == nil {
		_ = json.Unmarshal(data, &rec)
	}
	return rec
}

func writeAgentRecord(env llmcontext.Lookup, rec map[string]string) error {
	file := agentRecordFile(env)
	if len(rec) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	return os.WriteFile(file, append(data, '\n'), 0o600)
}

// isAgentWrapper reports whether the file at path is a script Keylatch wrote.
func isAgentWrapper(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	return bytes.Contains(head[:n], []byte(wrapperMarker))
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0)
}

// findRealExecutable searches PATH for one of the names, skipping the files
// Keylatch wrote itself, so it returns the harness and never a wrapper.
func findRealExecutable(names []string) (string, bool) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, name := range names {
			candidates := []string{filepath.Join(dir, name)}
			if runtime.GOOS == "windows" {
				candidates = append(candidates, filepath.Join(dir, name+".exe"), filepath.Join(dir, name+".cmd"))
			}
			for _, p := range candidates {
				if isExecutableFile(p) && !isAgentWrapper(p) {
					abs, err := filepath.Abs(p)
					if err == nil {
						return abs, true
					}
				}
			}
		}
	}
	return "", false
}

// resolveAgentExecutable returns the absolute path `run --agent` starts: the
// path `setup agent` recorded when it still names a real executable, else the
// first real match on PATH.
func resolveAgentExecutable(env llmcontext.Lookup, d harness.Descriptor) (string, error) {
	if p := readAgentRecord(env)[d.ID]; filepath.IsAbs(p) && isExecutableFile(p) && !isAgentWrapper(p) {
		return p, nil
	}
	if p, ok := findRealExecutable(d.Executables); ok {
		return p, nil
	}
	return "", noAgentExecutable(d)
}

// shellProfile is the file a shell reads at start and the line that defines an alias.
type shellProfile struct {
	shell string
	file  string
	alias func(name, self, id string) string
}

func detectShellProfile(home string) shellProfile {
	shell := filepath.Base(os.Getenv("SHELL"))
	switch {
	case shell == "zsh":
		return shellProfile{"zsh", filepath.Join(home, ".zshrc"), func(n, s, id string) string {
			return fmt.Sprintf("alias %s=%s", n, shQuote(shQuote(s)+" run --agent "+id+" --"))
		}}
	case shell == "fish":
		return shellProfile{"fish", filepath.Join(home, ".config", "fish", "config.fish"), func(n, s, id string) string {
			return fmt.Sprintf("alias %s %s", n, fishQuote(fishQuote(s)+" run --agent "+id+" --"))
		}}
	case runtime.GOOS == "windows" || shell == "pwsh" || shell == "powershell":
		file := filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
		if runtime.GOOS != "windows" {
			file = filepath.Join(home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1")
		}
		return shellProfile{"powershell", file, func(n, s, id string) string {
			return fmt.Sprintf("function %s { & '%s' run --agent %s -- @args }", n, strings.ReplaceAll(s, "'", "''"), id)
		}}
	}
	return shellProfile{"bash", filepath.Join(home, ".bashrc"), func(n, s, id string) string {
		return fmt.Sprintf("alias %s=%s", n, shQuote(shQuote(s)+" run --agent "+id+" --"))
	}}
}

// managedBlock is the text setup agent owns in a profile.
func managedBlock(id, line string) string {
	return fmt.Sprintf(profileBegin+"\n%s\n"+profileEnd+"\n", id, line, id)
}

// withBlock returns content with the managed block for id replaced, or appended.
func withBlock(content, id, block string) string {
	if before, rest, ok := strings.Cut(content, fmt.Sprintf(profileBegin+"\n", id)); ok {
		if _, after, ok := strings.Cut(rest, fmt.Sprintf(profileEnd+"\n", id)); ok {
			return before + block + after
		}
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + block
}

// withoutBlock returns content with the managed block for id removed.
func withoutBlock(content, id string) string {
	before, rest, ok := strings.Cut(content, fmt.Sprintf(profileBegin+"\n", id))
	if !ok {
		return content
	}
	if _, after, ok := strings.Cut(rest, fmt.Sprintf(profileEnd+"\n", id)); ok {
		return before + after
	}
	return content
}

// unifiedAdd renders the change from old to new as a small diff.
func unifiedAdd(file, oldText, newText string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", file, file)
	oldLines := strings.Split(strings.TrimSuffix(oldText, "\n"), "\n")
	newLines := strings.Split(strings.TrimSuffix(newText, "\n"), "\n")
	inOld := map[string]bool{}
	for _, l := range oldLines {
		inOld[l] = true
	}
	inNew := map[string]bool{}
	for _, l := range newLines {
		inNew[l] = true
	}
	for _, l := range oldLines {
		if oldText != "" && !inNew[l] {
			fmt.Fprintf(&b, "-%s\n", l)
		}
	}
	for _, l := range newLines {
		if !inOld[l] {
			fmt.Fprintf(&b, "+%s\n", l)
		}
	}
	return b.String()
}

func wrapperDir(home string) string { return filepath.Join(home, ".local", "bin") }

func wrapperPath(home, exeName string) string {
	name := exeName
	if runtime.GOOS == "windows" {
		name += ".cmd"
	}
	return filepath.Join(wrapperDir(home), name)
}

func wrapperScript(self, id string) string {
	if runtime.GOOS == "windows" {
		self = strings.NewReplacer("%", "%%", `"`, `""`).Replace(self)
		return fmt.Sprintf("@echo off\r\nrem %s\r\n\"%s\" run --agent %s -- %%*\r\n", wrapperMarker, self, id)
	}
	return fmt.Sprintf("#!/bin/sh\n# %s\nexec '%s' run --agent %s -- \"$@\"\n", wrapperMarker, strings.ReplaceAll(self, "'", `'\''`), id)
}

// agentLauncherPlan is what setup agent would write to start a harness through run --agent.
type agentLauncherPlan struct {
	kind   string // "alias" or "wrapper"
	file   string
	oldTxt string
	newTxt string
	// skip is why the plan must not be offered; empty when it can be applied.
	skip string
}

func planAlias(d harness.Descriptor, self, home string) agentLauncherPlan {
	p := detectShellProfile(home)
	old, _ := os.ReadFile(p.file)
	line := p.alias(d.Executables[0], self, d.ID)
	return agentLauncherPlan{"alias", p.file, string(old), withBlock(string(old), d.ID, managedBlock(d.ID, line)), ""}
}

// samePath reports whether a and b name the same file, through symlinks too.
func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	if errA == nil && errB == nil && ra == rb {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// wrapperBlocker says why a wrapper cannot be written at file, or "" when it
// can: the real harness may sit there, or any file that is not a wrapper of ours.
func wrapperBlocker(file, real string) string {
	if samePath(file, real) {
		return file + " is the harness itself"
	}
	info, err := os.Lstat(file)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ""
	case err != nil:
		return err.Error()
	case info.Mode()&os.ModeSymlink != 0, !info.Mode().IsRegular():
		return file + " is not a plain file Keylatch wrote"
	case !isAgentWrapper(file):
		return file + " exists and is not a Keylatch wrapper"
	}
	return ""
}

func planWrapper(d harness.Descriptor, self, home, real string) agentLauncherPlan {
	file := wrapperPath(home, d.Executables[0])
	plan := agentLauncherPlan{kind: "wrapper", file: file, newTxt: wrapperScript(self, d.ID)}
	if plan.skip = wrapperBlocker(file, real); plan.skip == "" {
		old, _ := os.ReadFile(file)
		plan.oldTxt = string(old)
	}
	return plan
}

func (p agentLauncherPlan) apply(real string) error {
	if err := os.MkdirAll(filepath.Dir(p.file), 0o750); err != nil {
		return err
	}
	if p.kind != "wrapper" {
		return writeProfileAtomic(p.file, []byte(p.newTxt))
	}
	if why := wrapperBlocker(p.file, real); why != "" {
		return errors.New(why)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.file), ".keylatch-wrapper-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(p.newTxt); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.file)
}

func pathBefore(dir, real string) bool {
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == dir {
			return true
		}
		if d == filepath.Dir(real) {
			return false
		}
	}
	return false
}

// offerAgentLauncher records the harness's real path and, when the person at
// the terminal agrees after seeing the diff, writes a shell alias or a wrapper
// on PATH so typing the harness name starts it through run --agent.
func offerAgentLauncher(c *cobra.Command, d harness.Descriptor, dryRun bool) error {
	env := llmcontext.DefaultLookup
	out, errOut := c.OutOrStdout(), c.ErrOrStderr()
	if llmcontext.IsLLMSession(env) {
		fmt.Fprintln(errOut, "  Not offering a launcher inside an agent session; run this from your own terminal.")
		return nil
	}
	real, ok := findRealExecutable(d.Executables)
	if !ok {
		fmt.Fprintf(errOut, "  %s is not on PATH; start it with: keylatch run --agent %s\n", d.Executables[0], d.ID)
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	if abs, e := filepath.Abs(self); e == nil {
		self = abs
	}
	fmt.Fprintf(out, "\nStart %s through Keylatch so every session is classified as an agent.\n", d.ID)
	fmt.Fprintf(out, "Real executable: %s (recorded; the launcher never resolves itself)\n", real)
	if why := launcherCheck(self, real); why != "" {
		fmt.Fprintf(out, "Not writing a launcher: %s. Start it with: keylatch run --agent %s\n", why, d.ID)
		return nil
	}
	alias, wrapper := planAlias(d, self, home), planWrapper(d, self, home, real)
	fmt.Fprintf(out, "\nAlias (interactive shells only):\n%s\n", unifiedAdd(alias.file, alias.oldTxt, alias.newTxt))
	if wrapper.skip != "" {
		fmt.Fprintf(out, "No wrapper on PATH offered: %s.\n", wrapper.skip)
	} else {
		fmt.Fprintf(out, "Wrapper on PATH (also IDE extensions and launchers):\n%s\n", unifiedAdd(wrapper.file, wrapper.oldTxt, wrapper.newTxt))
	}
	if wrapper.skip == "" && !pathBefore(wrapperDir(home), real) {
		fmt.Fprintf(out, "Note: %s is not before %s on PATH, so a wrapper would not shadow the real %s.\n", wrapperDir(home), filepath.Dir(real), d.Executables[0])
	}
	if dryRun {
		return nil
	}
	if !interactiveStdin() {
		fmt.Fprintln(out, "Not changing anything: no terminal to confirm on. Start it with: keylatch run --agent "+d.ID)
		return nil
	}
	if wrapper.skip != "" {
		fmt.Fprint(out, "Add [a]lias or [n]o? ")
	} else {
		fmt.Fprint(out, "Add [a]lias, [w]rapper, or [n]o? ")
	}
	answer := strings.ToLower(strings.TrimSpace(readLine()))
	var plan agentLauncherPlan
	switch {
	case strings.HasPrefix(answer, "a"):
		plan = alias
	case strings.HasPrefix(answer, "w") && wrapper.skip == "":
		plan = wrapper
	default:
		fmt.Fprintln(out, "Left as is. Start it with: keylatch run --agent "+d.ID)
		return nil
	}
	rec := readAgentRecord(env)
	rec[d.ID] = real
	if err := writeAgentRecord(env, rec); err != nil {
		return NewInternalError("record the %s path: %v", d.ID, err)
	}
	if err := plan.apply(real); err != nil {
		return NewInternalError("write %s: %v", plan.file, err)
	}
	fmt.Fprintf(out, "Wrote %s. Open a new shell for it to take effect.\n", plan.file)
	return nil
}

// removeAgentLauncher undoes offerAgentLauncher for one harness.
func removeAgentLauncher(c *cobra.Command, d harness.Descriptor, dryRun bool) error {
	env := llmcontext.DefaultLookup
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	out := c.OutOrStdout()
	p := detectShellProfile(home)
	for _, file := range []string{p.file, filepath.Join(home, ".bashrc"), filepath.Join(home, ".zshrc"), filepath.Join(home, ".config", "fish", "config.fish")} {
		old, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		updated := withoutBlock(string(old), d.ID)
		if updated == string(old) {
			continue
		}
		fmt.Fprint(out, unifiedAdd(file, string(old), updated))
		if !dryRun {
			if err := writeProfileAtomic(file, []byte(updated)); err != nil {
				return NewInternalError("write %s: %v", file, err)
			}
		}
	}
	if w := wrapperPath(home, d.Executables[0]); isAgentWrapper(w) {
		fmt.Fprintf(out, "remove %s\n", w)
		if !dryRun {
			if err := os.Remove(w); err != nil {
				return NewInternalError("remove %s: %v", w, err)
			}
		}
	}
	if dryRun {
		return nil
	}
	rec := readAgentRecord(env)
	delete(rec, d.ID)
	return writeAgentRecord(env, rec)
}

// shQuote quotes s for a POSIX shell word.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// fishQuote quotes s as a fish single-quoted word.
func fishQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(s) + "'"
}

// writeProfileAtomic replaces a shell profile with data through a temporary
// file and a rename, so a crash never leaves half a profile. It keeps the mode
// the file had and refuses a symlink or other file that is not plain: the
// profile may be managed elsewhere, and writing through the link would change
// that file instead.
func writeProfileAtomic(file string, data []byte) error {
	mode := os.FileMode(0o600)
	switch info, err := os.Lstat(file); {
	case err == nil:
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a plain file, so Keylatch does not write to it", file)
		}
		mode = info.Mode().Perm()
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".keylatch-profile-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// launcherCheck is launcherUnsafe; tests replace it.
var launcherCheck = launcherUnsafe

// resolveExistingPath resolves links in path, and in the closest folder that
// exists when the path itself does not yet. Windows reports a temporary folder
// by its short name until it is resolved, so a file not created yet has to be
// resolved through its folder to be compared with the resolved folder.
func resolveExistingPath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	dir, base := filepath.Split(filepath.Clean(path))
	if dir == "" || dir == path || filepath.Clean(dir) == filepath.Clean(path) {
		return path
	}
	return filepath.Join(resolveExistingPath(filepath.Clean(dir)), base)
}

// launcherUnsafe says why Keylatch must not write a launcher that runs the
// given executables, or "" when it can: a file in a temporary directory, or one
// that other users can change, is not something to start an agent through.
func launcherUnsafe(files ...string) string {
	temps := []string{os.TempDir(), "/tmp", "/var/tmp"}
	for _, f := range files {
		resolved := resolveExistingPath(f)
		for _, t := range temps {
			t = resolveExistingPath(t)
			for _, candidate := range []string{f, resolved} {
				if rel, err := filepath.Rel(t, candidate); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
					return f + " is in a temporary directory"
				}
			}
		}
		if runtime.GOOS == "windows" {
			continue
		}
		for _, p := range []string{resolved, filepath.Dir(resolved)} {
			if info, err := os.Stat(p); err == nil && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
				return p + " can be changed by other users"
			}
		}
	}
	return ""
}
