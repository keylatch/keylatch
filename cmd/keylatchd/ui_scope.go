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

// recordUIRefusal writes a refused presence.decision event. Replaced in tests.
var recordUIRefusal = cli.RecordPresenceRefusal

// Replaced in tests.
var (
	parentExe = parentExecutable
	ownExe    = os.Executable
	ppidNow   = os.Getppid
)

// desktopBinaryName is the desktop app's main binary, pinned by mainBinaryName
// in src-tauri/tauri.conf.json so it is the same on every platform (Windows
// adds .exe).
const desktopBinaryName = "keylatch-app"

// parentSnapshot is one reading of the parent process.
type parentSnapshot struct {
	path string // resolved executable path
	ppid int
	ok   bool // the parent runs desktopBinaryName from keylatchd's directory
}

// snapshotParent reads the parent's executable and decides whether it looks
// like the desktop app: a file named desktopBinaryName in the directory
// keylatchd runs from, which is where the desktop bundle places its sidecar.
// Other programs in that directory (a package puts both in /usr/bin) do not
// count. Both paths are compared after resolving symlinks, and a path that
// cannot be resolved, or a parent that cannot be read, is not the desktop app.
//
// This raises the bar; it is not a boundary, since same-user code can copy
// both binaries. Issuing each token still needs the platform prompt, and
// approving requests needs presence at the broker.
func snapshotParent() parentSnapshot {
	snap := parentSnapshot{ppid: ppidNow()}
	parent, err := parentExe()
	if err != nil {
		return snap
	}
	self, err := ownExe()
	if err != nil {
		return snap
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return snap
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return snap
	}
	snap.path = parent
	pd, sd := filepath.Dir(parent), filepath.Dir(self)
	name := filepath.Base(parent)
	switch runtime.GOOS {
	case "windows":
		snap.ok = strings.EqualFold(name, desktopBinaryName+".exe") && strings.EqualFold(pd, sd)
	case "darwin":
		snap.ok = strings.EqualFold(name, desktopBinaryName) && strings.EqualFold(pd, sd)
	default:
		snap.ok = name == desktopBinaryName && pd == sd
	}
	return snap
}

// uiScope picks the scope the UI server runs with. before is the parent
// reading taken ahead of reading the IPC key.
//
// The desktop sidecar (--from-desktop-shell) gets token-minting scope without
// a startup prompt only if the parent looked like the desktop app both before
// the key was read and now, as the same file under the same pid. A parent that
// swaps its executable in between is not accepted. This is a hardening layer,
// not a boundary: it says the parent runs a file named keylatch-app in
// keylatchd's directory, and same-user code can copy both binaries. Issuing
// each token still needs the platform prompt, and approving requests needs
// presence at the broker.
//
// Every other launch asks a person to approve at the terminal first; when that
// cannot happen (no terminal, a refusal) it serves the read scope. An agent
// session is refused outright, and the refusal is audited.
func uiScope(ctx context.Context, fromDesktopShell, isLLM bool, before parentSnapshot, errw io.Writer) ui.UISessionScope {
	if fromDesktopShell && before.ok {
		if after := snapshotParent(); after.ok && after.path == before.path && after.ppid == before.ppid {
			return ui.ScopeTokenMinting
		}
	}
	if isLLM {
		recordUIRefusal(ctx, presence.ActionUIAdmin)
		fmt.Fprintf(errw, "keylatchd: %s scope not granted; serving %s scope\n", ui.ScopeTokenMinting, ui.ScopeStatusOnly)
		return ui.ScopeStatusOnly
	}
	if err := requireUIPresence(ctx, presence.ActionUIAdmin, fmt.Sprintf("Open the local UI with %s scope", ui.ScopeTokenMinting)); err != nil {
		fmt.Fprintf(errw, "keylatchd: %s scope not granted; serving %s scope\n", ui.ScopeTokenMinting, ui.ScopeStatusOnly)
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
