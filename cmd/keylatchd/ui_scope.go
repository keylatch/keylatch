package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/ui"
	"golang.org/x/term"
)

// requireUIPresence asks a person to approve the action. Replaced in tests.
var requireUIPresence = func(ctx context.Context, action presence.Action, summary string) error {
	_, err := presence.Require(ctx, action, summary)
	return err
}

// stdoutIsTTY reports whether stdout is a terminal. Replaced in tests.
var stdoutIsTTY = func() bool { return term.IsTerminal(int(os.Stdout.Fd())) }

// uiScope picks the scope the UI server runs with.
//
// The desktop sidecar (--from-desktop-shell) is started by the signed-in
// desktop app, which authenticates to it with a key passed over an inherited
// descriptor, so it serves token-minting scope without a prompt; each token
// still needs the platform prompt at issue time.
//
// A standalone daemon has no such parent. It serves token-minting scope only
// after a person approves at the terminal; when that cannot happen (no
// terminal, an agent session, a refusal) it serves the read scope.
func uiScope(ctx context.Context, fromDesktopShell, isLLM bool, errw io.Writer) ui.UISessionScope {
	if fromDesktopShell {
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
// the one-time session token, so only a terminal sees it.
func announceBootstrapURL(w io.Writer, url string, tty bool) {
	if !tty {
		fmt.Fprintln(w, "keylatchd: stdout is not a terminal, so the one-time UI URL is not printed")
		return
	}
	fmt.Fprintf(w, "keylatchd: open this URL in your browser:\n\n  %s\n\n", url)
}
