package completion

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// Target is where the script of one shell is written and what the person
// does so that the shell loads it.
type Target struct {
	Shell Shell
	// Path is the file the script is written to.
	Path string
	// Hint says how to have the shell load it.
	Hint string
}

// TargetFor returns where a shell's completion script goes under dir, Keylatch's
// own configuration directory. Keylatch never edits a shell profile for this:
// the hint names the one line to add.
func TargetFor(shell Shell, dir string) (Target, error) {
	switch shell {
	case Bash:
		p := filepath.Join(dir, "keylatch.bash")
		return Target{Bash, p, "add to ~/.bashrc: source " + p}, nil
	case Fish:
		p := filepath.Join(dir, "keylatch.fish")
		return Target{Fish, p, "add to ~/.config/fish/config.fish: source " + p}, nil
	case Zsh:
		return Target{Zsh, filepath.Join(dir, "_keylatch"), "add to ~/.zshrc before compinit: fpath=(" + dir + " $fpath)"}, nil
	case PowerShell:
		p := filepath.Join(dir, "keylatch.ps1")
		return Target{PowerShell, p, "add to your PowerShell profile: . " + p}, nil
	}
	return Target{}, fmt.Errorf("unsupported shell %q: valid shells are zsh, bash, fish, pwsh", shell)
}

// Install writes the completion script of the root command for a shell.
func Install(shell Shell, root *cobra.Command, dir string) (Target, error) {
	t, err := TargetFor(shell, dir)
	if err != nil {
		return Target{}, err
	}
	script, err := Generate(shell, root)
	if err != nil {
		return Target{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Target{}, err
	}
	if err := os.WriteFile(t.Path, []byte(script), 0o600); err != nil {
		return Target{}, err
	}
	return t, nil
}

// ShellFromPath names the shell a $SHELL value points at; bash when unknown.
func ShellFromPath(shellPath string) Shell {
	switch filepath.Base(shellPath) {
	case "zsh":
		return Zsh
	case "fish":
		return Fish
	case "pwsh", "powershell":
		return PowerShell
	}
	return Bash
}
