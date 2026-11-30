package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/ui"
	"golang.org/x/term"
)

// requireUIPresence asks a person to approve the action and records the
// presence.decision event for approvals and refusals alike. Replaced in tests.
var requireUIPresence = cli.RequirePresence

// stdoutIsTTY reports whether stdout is a terminal. Replaced in tests.
var stdoutIsTTY = func() bool { return term.IsTerminal(int(os.Stdout.Fd())) }

// Replaced in tests.
var (
	parentExe = parentExecutable
	ownExe    = os.Executable
)

// desktopBinaryName is the desktop app's main binary, pinned by mainBinaryName
// in src-tauri/tauri.conf.json so it is the same on every platform (Windows
// adds .exe).
const desktopBinaryName = "keylatch-app"

// parentIsDesktopApp reports whether the process that started this one is the
// desktop app itself: the executable named desktopBinaryName, in the directory
// keylatchd runs from, which is where the desktop bundle places its sidecar.
// Other programs in that directory (a package puts both in /usr/bin) do not
// count. Both paths are compared after resolving symlinks. Where the parent
// cannot be determined the answer is no.
func parentIsDesktopApp() bool {
	parent, err := parentExe()
	if err != nil {
		return false
	}
	self, err := ownExe()
	if err != nil {
		return false
	}
	parent, self = realPath(parent), realPath(self)
	pd, sd := filepath.Dir(parent), filepath.Dir(self)
	name := filepath.Base(parent)
	switch runtime.GOOS {
	case "windows":
		return strings.EqualFold(name, desktopBinaryName+".exe") && strings.EqualFold(pd, sd)
	case "darwin":
		return strings.EqualFold(name, desktopBinaryName) && strings.EqualFold(pd, sd)
	}
	return name == desktopBinaryName && pd == sd
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// uiScope picks the scope the UI server runs with.
//
// The desktop sidecar (--from-desktop-shell) gets token-minting scope without
// a prompt only when its parent is the bundled desktop app. The IPC key it
// reads does not prove that: any same-user process can hand over a key. The
// parent check does, and each token still needs the platform prompt when it is
// issued.
//
// Every other launch, a standalone daemon or a sidecar flag with a different
// parent, serves token-minting scope only after a person approves at the
// terminal; when that cannot happen (no terminal, an agent session, a refusal)
// it serves the read scope.
func uiScope(ctx context.Context, fromDesktopShell, isLLM bool, errw io.Writer) ui.UISessionScope {
	if fromDesktopShell && parentIsDesktopApp() {
		return ui.ScopeTokenMinting
	}
	if isLLM {
		return ui.ScopeStatusOnly
	}
	err := requireUIPresence(ctx, presence.ActionUIAdmin, fmt.Sprintf("Open the local UI with %s scope", ui.ScopeTokenMinting))
	if err != nil {
		fmt.Fprintf(errw, "keylatchd: %s scope not granted (%v); serving %s scope\n", ui.ScopeTokenMinting, err, ui.ScopeStatusOnly)
		return ui.ScopeStatusOnly
	}
	return ui.ScopeTokenMinting
}

// announceBootstrapURL tells a person where to open the UI. The URL carries
// the one-time session token, so only a terminal sees it; without one, the
// hint on errw points to the command that opens the UI.
func announceBootstrapURL(w, errw io.Writer, url string, tty bool) {
	if !tty {
		fmt.Fprintln(w, "keylatchd: stdout is not a terminal, so the one-time UI URL is not printed")
		fmt.Fprintln(errw, "keylatchd: to open the UI, run `keylatch ui` in a terminal")
		return
	}
	fmt.Fprintf(w, "keylatchd: open this URL in your browser:\n\n  %s\n\n", url)
}
