package main

import (
	"bytes"
	"context"
	"errors"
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

func TestKeylatchdSidecarGetsTokenMintingWithoutPrompt(t *testing.T) {
	calls := stubPresence(t, errors.New("must not be asked"))
	var errw bytes.Buffer
	if got := uiScope(context.Background(), true, false, &errw); got != ui.ScopeTokenMinting {
		t.Fatalf("sidecar scope = %s, want token-minting", got)
	}
	if *calls != 0 || errw.Len() != 0 {
		t.Fatalf("sidecar asked for presence (%d calls) or wrote %q", *calls, errw.String())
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
	var tty, pipe bytes.Buffer
	announceBootstrapURL(&tty, url, true)
	announceBootstrapURL(&pipe, url, false)
	if !strings.Contains(tty.String(), url) {
		t.Fatalf("terminal output lacks the URL: %q", tty.String())
	}
	if strings.Contains(pipe.String(), "?b=") {
		t.Fatalf("non-terminal output leaks the URL: %q", pipe.String())
	}
}
