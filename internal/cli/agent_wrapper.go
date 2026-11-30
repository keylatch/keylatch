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
	if p := readAgentRecord(env)[d.ID]; p != "" && isExecutableFile(p) && !isAgentWrapper(p) {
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
			return fmt.Sprintf("alias %s=\"%s run --agent %s --\"", n, shQuote(s), id)
		}}
	case shell == "fish":
		return shellProfile{"fish", filepath.Join(home, ".config", "fish", "config.fish"), func(n, s, id string) string {
			return fmt.Sprintf("alias %s \"%s run --agent %s --\"", n, shQuote(s), id)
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
		return fmt.Sprintf("alias %s=\"%s run --agent %s --\"", n, shQuote(s), id)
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
}

func planAlias(d harness.Descriptor, self, home string) agentLauncherPlan {
	p := detectShellProfile(home)
	old, _ := os.ReadFile(p.file)
	line := p.alias(d.Executables[0], self, d.ID)
	return agentLauncherPlan{"alias", p.file, string(old), withBlock(string(old), d.ID, managedBlock(d.ID, line))}
}

func planWrapper(d harness.Descriptor, self, home string) agentLauncherPlan {
	file := wrapperPath(home, d.Executables[0])
	old, _ := os.ReadFile(file)
	return agentLauncherPlan{"wrapper", file, string(old), wrapperScript(self, d.ID)}
}

func (p agentLauncherPlan) apply() error {
	if err := os.MkdirAll(filepath.Dir(p.file), 0o750); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if p.kind == "wrapper" {
		mode = 0o700
	}
	return os.WriteFile(p.file, []byte(p.newTxt), mode)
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
	alias, wrapper := planAlias(d, self, home), planWrapper(d, self, home)
	fmt.Fprintf(out, "\nStart %s through Keylatch so every session is classified as an agent.\n", d.ID)
	fmt.Fprintf(out, "Real executable: %s (recorded; the launcher never resolves itself)\n", real)
	fmt.Fprintf(out, "\nAlias (interactive shells only):\n%s\n", unifiedAdd(alias.file, alias.oldTxt, alias.newTxt))
	fmt.Fprintf(out, "Wrapper on PATH (also IDE extensions and launchers):\n%s\n", unifiedAdd(wrapper.file, wrapper.oldTxt, wrapper.newTxt))
	if !pathBefore(wrapperDir(home), real) {
		fmt.Fprintf(out, "Note: %s is not before %s on PATH, so a wrapper would not shadow the real %s.\n", wrapperDir(home), filepath.Dir(real), d.Executables[0])
	}
	if dryRun {
		return nil
	}
	if !interactiveStdin() {
		fmt.Fprintln(out, "Not changing anything: no terminal to confirm on. Start it with: keylatch run --agent "+d.ID)
		return nil
	}
	fmt.Fprint(out, "Add [a]lias, [w]rapper, or [n]o? ")
	answer := strings.ToLower(strings.TrimSpace(readLine()))
	var plan agentLauncherPlan
	switch {
	case strings.HasPrefix(answer, "a"):
		plan = alias
	case strings.HasPrefix(answer, "w"):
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
	if err := plan.apply(); err != nil {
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
			if err := os.WriteFile(file, []byte(updated), 0o600); err != nil {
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
