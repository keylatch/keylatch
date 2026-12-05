package backend

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/manifest"
)

func TestUnsupportedError_MessageDependsOnOptIn(t *testing.T) {
	blocked := &UnsupportedError{Name: "x", Status: manifest.Unavailable, Supported: []string{"bw", "op"}}
	msg := blocked.Error()
	if !strings.Contains(msg, "cannot be enabled") || strings.Contains(msg, AllowUnsupportedEnv) {
		t.Errorf("a backend that cannot be enabled must not suggest the opt-in: %s", msg)
	}
	if !strings.Contains(msg, "#backends-that-cannot-be-enabled") || !strings.Contains(msg, "bw, op") {
		t.Errorf("message must link the migration section and list the managers: %s", msg)
	}

	optable := &UnsupportedError{Name: "x", Status: manifest.Unavailable, Supported: []string{"bw", "op"}, OptIn: true}
	msg = optable.Error()
	if !strings.Contains(msg, AllowUnsupportedEnv+"=x") || !strings.Contains(msg, "#backends-that-are-not-in-this-release") {
		t.Errorf("an opt-in backend must say how to opt in and link its section: %s", msg)
	}
}

func TestUnsupportedError_IsMatchesSentinelsByOptIn(t *testing.T) {
	blocked := &UnsupportedError{Name: "x"}
	if !errors.Is(blocked, ErrUnsupportedBackend) || !errors.Is(blocked, ErrUnavailable) {
		t.Error("a backend that cannot be enabled matches both sentinels")
	}
	optable := &UnsupportedError{Name: "x", OptIn: true}
	if !errors.Is(optable, ErrUnsupportedBackend) {
		t.Error("an opt-in backend matches ErrUnsupportedBackend")
	}
	if errors.Is(optable, ErrUnavailable) {
		t.Error("an opt-in backend must not match ErrUnavailable")
	}
	if errors.Is(blocked, errors.New("other")) {
		t.Error("an unrelated error must not match")
	}
}

func TestMigrationDoc_PicksTheSectionByOptIn(t *testing.T) {
	if got := MigrationDoc("x", false); got != "docs/backends/moving-off-file.md#backends-that-cannot-be-enabled" {
		t.Errorf("MigrationDoc(false) = %s", got)
	}
	if got := MigrationDoc("x", true); got != "docs/backends/moving-off-file.md#backends-that-are-not-in-this-release" {
		t.Errorf("MigrationDoc(true) = %s", got)
	}
}

func TestOptedIn_MatchesAliasesAndIgnoresBlanks(t *testing.T) {
	cases := []struct {
		name, list string
		want       bool
	}{
		{"aws-sm", "", false},
		{"aws-sm", "awssm", true},
		{"aws-sm", " file , aws-secrets ", true},
		{"aws-sm", "file,keychain", false},
		{"aws-sm", "unknown-name", false},
		{"file", "file", true},
	}
	for _, c := range cases {
		if got := optedIn(c.name, c.list); got != c.want {
			t.Errorf("optedIn(%q, %q) = %v, want %v", c.name, c.list, got, c.want)
		}
	}
}

func TestOptInEnvValue_KeepsOnlyBackendsTheManifestAllowsOptInFor(t *testing.T) {
	t.Setenv(AllowUnsupportedEnv, "")
	if got := OptInEnvValue(); got != "" {
		t.Errorf("OptInEnvValue with no opt-in = %q, want empty", got)
	}
	// Enabled, removed and unknown names never carry an opt-in.
	t.Setenv(AllowUnsupportedEnv, "file, keeper,not-a-backend,,file")
	if got := OptInEnvValue(); got != "" {
		t.Errorf("OptInEnvValue = %q, want empty: none of these may be opted into", got)
	}
}

func TestWarnUnsupported_NoticeNamesTheEnvAndAppearsOncePerBackend(t *testing.T) {
	var out bytes.Buffer
	oldOut := warnOut
	warnOut = &out
	warnedMu.Lock()
	oldWarned := warned
	warned = map[string]bool{}
	warnedMu.Unlock()
	t.Cleanup(func() {
		warnOut = oldOut
		warnedMu.Lock()
		warned = oldWarned
		warnedMu.Unlock()
	})

	warnUnsupported("x", manifest.Unavailable, "")
	warnUnsupported("x", manifest.Unavailable, "")
	msg := out.String()
	if strings.Count(msg, "using backend") != 1 {
		t.Fatalf("the notice must print once per backend: %q", msg)
	}
	if !strings.Contains(msg, AllowUnsupportedEnv) || !strings.Contains(msg, "not tracked by the support manifest") {
		t.Errorf("a backend without a note says it is untracked: %q", msg)
	}

	out.Reset()
	warnUnsupported("y", manifest.Unavailable, "no live test")
	if !strings.Contains(out.String(), "Unproven: no live test") {
		t.Errorf("the manifest note must appear: %q", out.String())
	}
}
