package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/ui"
)

func stubPresence(t *testing.T, err error) *int {
	t.Helper()
	prev := requireUIPresence
	calls := 0
	requireUIPresence = func(context.Context, presence.Action, string) error {
		calls++
		return err
	}
	t.Cleanup(func() { requireUIPresence = prev })
	return &calls
}

func stubParent(t *testing.T, parent, self string, parentErr error) {
	t.Helper()
	pp, po := parentExe, ownExe
	parentExe = func() (string, error) { return parent, parentErr }
	ownExe = func() (string, error) { return self, nil }
	t.Cleanup(func() { parentExe, ownExe = pp, po })
}

func bundle(name string) (self, parent string) {
	// A package installs the app and its sidecar into the same system bin directory.
	dir := filepath.Join(string(filepath.Separator), "usr", "bin")
	return filepath.Join(dir, "keylatchd"), filepath.Join(dir, name)
}

func TestKeylatchdSidecarWithDesktopParentGetsTokenMintingWithoutPrompt(t *testing.T) {
	calls := stubPresence(t, errors.New("must not be asked"))
	self, parent := bundle(desktopBinaryName)
	if runtime.GOOS == "windows" {
		parent += ".exe"
	}
	stubParent(t, parent, self, nil)
	var errw bytes.Buffer
	if got := uiScope(context.Background(), true, false, &errw); got != ui.ScopeTokenMinting {
		t.Fatalf("sidecar scope = %s, want token-minting", got)
	}
	if *calls != 0 || errw.Len() != 0 {
		t.Fatalf("sidecar asked for presence (%d calls) or wrote %q", *calls, errw.String())
	}
}

func TestKeylatchdSidecarFlagWithWrongParentIsPrompted(t *testing.T) {
	self, _ := bundle("")
	cases := map[string]struct {
		parent string
		err    error
	}{
		"other directory": {filepath.Join(string(filepath.Separator), "tmp", "evil"), nil},
		"cli in bundle":   {filepath.Join(filepath.Dir(self), "keylatch"), nil},
		"shell beside it": {filepath.Join(filepath.Dir(self), "bash"), nil},
		"interpreter":     {filepath.Join(filepath.Dir(self), "python3"), nil},
		"similar name":    {filepath.Join(filepath.Dir(self), "keylatch-app-helper"), nil},
		"self":            {self, nil},
		"unknown parent":  {"", errors.New("no answer")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			calls := stubPresence(t, presence.ErrNoTTY)
			stubParent(t, tc.parent, self, tc.err)
			var errw bytes.Buffer
			if got := uiScope(context.Background(), true, false, &errw); got != ui.ScopeStatusOnly {
				t.Fatalf("scope = %s, want status-only", got)
			}
			if *calls != 1 {
				t.Fatalf("presence asked %d times, want 1", *calls)
			}
		})
	}
}

func TestKeylatchdSidecarFlagWithWrongParentCanBeApproved(t *testing.T) {
	calls := stubPresence(t, nil)
	self, _ := bundle("")
	stubParent(t, filepath.Join(string(filepath.Separator), "tmp", "x"), self, nil)
	if got := uiScope(context.Background(), true, false, &bytes.Buffer{}); got != ui.ScopeTokenMinting || *calls != 1 {
		t.Fatalf("scope %s after %d prompts", got, *calls)
	}
}

func TestKeylatchdStandaloneNeedsPresenceForTokenMinting(t *testing.T) {
	calls := stubPresence(t, nil)
	var errw bytes.Buffer
	if got := uiScope(context.Background(), false, false, &errw); got != ui.ScopeTokenMinting {
		t.Fatalf("approved standalone scope = %s, want token-minting", got)
	}
	if *calls != 1 {
		t.Fatalf("presence asked %d times, want 1", *calls)
	}
}

func TestKeylatchdStandaloneFallsBackToReadWhenPresenceFails(t *testing.T) {
	for name, err := range map[string]error{
		"no terminal":  presence.ErrNoTTY,
		"agent":        presence.ErrAgentTerminal,
		"declined":     presence.ErrDenied,
		"unclassified": errors.New("boom"),
	} {
		t.Run(name, func(t *testing.T) {
			stubPresence(t, err)
			var errw bytes.Buffer
			if got := uiScope(context.Background(), false, false, &errw); got != ui.ScopeStatusOnly {
				t.Fatalf("scope = %s, want status-only", got)
			}
			if !strings.Contains(errw.String(), "not granted") {
				t.Fatalf("no explanation written: %q", errw.String())
			}
		})
	}
}

func TestKeylatchdLLMSessionIsNotPrompted(t *testing.T) {
	calls := stubPresence(t, nil)
	if got := uiScope(context.Background(), false, true, &bytes.Buffer{}); got != ui.ScopeStatusOnly {
		t.Fatalf("LLM scope = %s, want status-only", got)
	}
	if *calls != 0 {
		t.Fatal("an LLM session was prompted")
	}
}

func TestKeylatchdBootstrapURLOnlyOnTerminal(t *testing.T) {
	const url = "http://127.0.0.1:7890/__bootstrap?b=one-time"
	var tty, pipe, hint, ttyHint bytes.Buffer
	announceBootstrapURL(&tty, &ttyHint, url, true)
	announceBootstrapURL(&pipe, &hint, url, false)
	if !strings.Contains(tty.String(), url) || ttyHint.Len() != 0 {
		t.Fatalf("terminal output lacks the URL or hints: %q %q", tty.String(), ttyHint.String())
	}
	if strings.Contains(pipe.String(), "?b=") || strings.Contains(hint.String(), "?b=") {
		t.Fatalf("non-terminal output leaks the URL: %q %q", pipe.String(), hint.String())
	}
	if !strings.Contains(hint.String(), "keylatch ui") {
		t.Fatalf("no hint to run keylatch ui: %q", hint.String())
	}
}

func TestKeylatchdKeyFDModes(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	pi, _ := r.Stat()
	if !keyFDModeAllowed(pi.Mode()) {
		t.Fatal("pipe refused")
	}
	if !keyFDModeAllowed(os.ModeSocket) {
		t.Fatal("socket refused")
	}
	if keyFDModeAllowed(os.ModeDevice | os.ModeCharDevice) {
		t.Fatal("character device accepted")
	}
	f, err := os.CreateTemp(t.TempDir(), "k")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, _ := f.Stat()
	if keyFDModeAllowed(fi.Mode()) {
		t.Fatal("regular file accepted")
	}
	if z, err := os.Open(os.DevNull); err == nil {
		defer z.Close()
		zi, _ := z.Stat()
		if keyFDModeAllowed(zi.Mode()) {
			t.Fatal("/dev/null accepted")
		}
	}
}
