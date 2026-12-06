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

func stubRefusalRecorder(t *testing.T) *int {
	t.Helper()
	prev := recordUIRefusal
	n := 0
	recordUIRefusal = func(context.Context, presence.Action) { n++ }
	t.Cleanup(func() { recordUIRefusal = prev })
	return &n
}

// stubParents makes parentExe answer with each path in turn (the last one
// repeats), keylatchd run from self, and the ppid answer with ppids.
func stubParents(t *testing.T, self string, ppids []int, parents ...string) {
	t.Helper()
	pp, po, pn := parentExe, ownExe, ppidNow
	i, j := 0, 0
	parentExe = func() (string, error) {
		p := parents[min(i, len(parents)-1)]
		i++
		if p == "" {
			return "", errors.New("no answer")
		}
		return p, nil
	}
	ownExe = func() (string, error) { return self, nil }
	ppidNow = func() int {
		p := ppids[min(j, len(ppids)-1)]
		j++
		return p
	}
	t.Cleanup(func() { parentExe, ownExe, ppidNow = pp, po, pn })
}

// bundle creates keylatchd, the desktop binary and a shell in one directory,
// as a package installs them into /usr/bin.
func bundle(t *testing.T) (self, desktop, shell string) {
	t.Helper()
	dir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	mk := func(name string) string {
		p := filepath.Join(dir, name+suffix)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return mk("keylatchd"), mk(desktopBinaryName), mk("bash")
}

func TestKeylatchdSidecarWithDesktopParentGetsTokenMintingWithoutPrompt(t *testing.T) {
	calls := stubPresence(t, errors.New("must not be asked"))
	self, desktop, _ := bundle(t)
	stubParents(t, self, []int{42}, desktop)
	var errw bytes.Buffer
	before := snapshotParent()
	if got := uiScope(context.Background(), true, false, before, &errw); got != ui.ScopeTokenMinting {
		t.Fatalf("sidecar scope = %s, want token-minting", got)
	}
	if *calls != 0 || errw.Len() != 0 {
		t.Fatalf("sidecar asked for presence (%d calls) or wrote %q", *calls, errw.String())
	}
}

func TestKeylatchdSidecarFlagWithWrongParentIsPrompted(t *testing.T) {
	self, desktop, shell := bundle(t)
	other := filepath.Join(t.TempDir(), filepath.Base(desktop))
	if err := os.WriteFile(other, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"shell beside it":      shell,
		"other directory":      other,
		"self":                 self,
		"unresolvable path":    filepath.Join(filepath.Dir(self), "gone", filepath.Base(desktop)),
		"unknown parent":       "",
		"similar name":         filepath.Join(filepath.Dir(self), "keylatch-app-helper"),
		"missing desktop file": filepath.Join(filepath.Dir(self), "nothing"),
	}
	for name, parent := range cases {
		t.Run(name, func(t *testing.T) {
			calls := stubPresence(t, presence.ErrNoTTY)
			stubParents(t, self, []int{42}, parent)
			var errw bytes.Buffer
			if got := uiScope(context.Background(), true, false, snapshotParent(), &errw); got != ui.ScopeStatusOnly {
				t.Fatalf("scope = %s, want status-only", got)
			}
			if *calls != 1 {
				t.Fatalf("presence asked %d times, want 1", *calls)
			}
		})
	}
}

func TestKeylatchdSidecarParentChangedBetweenReadsIsPrompted(t *testing.T) {
	self, desktop, shell := bundle(t)
	cases := map[string]struct {
		ppids   []int
		parents []string
	}{
		"exe swapped to a shell": {[]int{42}, []string{desktop, shell}},
		"ppid changed":           {[]int{42, 43}, []string{desktop, desktop}},
		"second read fails":      {[]int{42}, []string{desktop, ""}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			calls := stubPresence(t, presence.ErrNoTTY)
			stubParents(t, self, tc.ppids, tc.parents...)
			before := snapshotParent()
			if !before.ok {
				t.Fatal("first read should pass")
			}
			if got := uiScope(context.Background(), true, false, before, &bytes.Buffer{}); got != ui.ScopeStatusOnly || *calls != 1 {
				t.Fatalf("scope %s after %d prompts", got, *calls)
			}
		})
	}
}

func TestKeylatchdSidecarFlagWithWrongParentCanBeApproved(t *testing.T) {
	calls := stubPresence(t, nil)
	self, _, shell := bundle(t)
	stubParents(t, self, []int{42}, shell)
	if got := uiScope(context.Background(), true, false, snapshotParent(), &bytes.Buffer{}); got != ui.ScopeTokenMinting || *calls != 1 {
		t.Fatalf("scope %s after %d prompts", got, *calls)
	}
}

func TestKeylatchdStandaloneNeedsPresenceForTokenMinting(t *testing.T) {
	calls := stubPresence(t, nil)
	if got := uiScope(context.Background(), false, false, parentSnapshot{}, &bytes.Buffer{}); got != ui.ScopeTokenMinting {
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
		"unclassified": errors.New("boom secret detail"),
	} {
		t.Run(name, func(t *testing.T) {
			stubPresence(t, err)
			var errw bytes.Buffer
			if got := uiScope(context.Background(), false, false, parentSnapshot{}, &errw); got != ui.ScopeStatusOnly {
				t.Fatalf("scope = %s, want status-only", got)
			}
			out := errw.String()
			if !strings.Contains(out, "not granted") || strings.Contains(out, "boom") || strings.Contains(out, "terminal") {
				t.Fatalf("stderr must be neutral: %q", out)
			}
		})
	}
}

func TestKeylatchdLLMSessionIsRefusedAndAudited(t *testing.T) {
	calls := stubPresence(t, nil)
	refusals := stubRefusalRecorder(t)
	if got := uiScope(context.Background(), false, true, parentSnapshot{}, &bytes.Buffer{}); got != ui.ScopeStatusOnly {
		t.Fatalf("LLM scope = %s, want status-only", got)
	}
	if *calls != 0 {
		t.Fatal("an LLM session was prompted")
	}
	if *refusals != 1 {
		t.Fatalf("refusal recorded %d times, want 1", *refusals)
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
