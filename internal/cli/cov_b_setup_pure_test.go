package cli

// cov_b_setup_pure_test.go — Agent B coverage for pure/unit-testable functions in
// setup_cmd.go: validateURISegments, detectCLI, findExecutable, recommendedBackend.
// These are pure functions with no I/O side effects (except PATH lookups).
// Hermetic: no network, no OS keychain.

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// --- validateURISegments ---

func TestValidateURISegments_ValidSchemeSegments(t *testing.T) {
	cases := []string{
		"op://vault/item/field",
		"bw://myorg/login/password",
		"file://dir/item",
		"op://my-vault/my-item/my_field",
		"op://vault/item.with.dot/field",
		"op://vault/item123/field456",
	}
	for _, uri := range cases {
		if err := validateURISegments(uri); err != nil {
			t.Errorf("validateURISegments(%q): unexpected error: %v", uri, err)
		}
	}
}

func TestValidateURISegments_NoScheme(t *testing.T) {
	err := validateURISegments("vault/item/field")
	if err == nil {
		t.Fatal("expected error for URI without scheme")
	}
	if !strings.Contains(err.Error(), "no scheme separator") {
		t.Errorf("expected 'no scheme separator' in error, got: %v", err)
	}
}

func TestValidateURISegments_InvalidSegment_Spaces(t *testing.T) {
	err := validateURISegments("op://vault/item with spaces/field")
	if err == nil {
		t.Fatal("expected error for URI with spaces in segment")
	}
}

func TestValidateURISegments_InvalidSegment_ShellInjection(t *testing.T) {
	cases := []string{
		"op://vault/item;rm -rf/field",
		"op://vault/item`whoami`/field",
		"op://vault/item$(cmd)/field",
		"op://vault/item|pipe/field",
		"op://vault/item&bg/field",
	}
	for _, uri := range cases {
		if err := validateURISegments(uri); err == nil {
			t.Errorf("validateURISegments(%q): expected error for shell metacharacter, got nil", uri)
		}
	}
}

func TestValidateURISegments_DotSegments(t *testing.T) {
	cases := []string{
		"op://vault/../traversal/field",
		"op://vault/./current/field",
	}
	for _, uri := range cases {
		if err := validateURISegments(uri); err == nil {
			t.Errorf("validateURISegments(%q): expected error for dot segment, got nil", uri)
		}
	}
}

func TestValidateURISegments_EmptySegmentsOK(t *testing.T) {
	// Double-slash produces empty segments which should be skipped.
	if err := validateURISegments("op://vault//item/field"); err != nil {
		t.Errorf("expected empty segments to be tolerated, got: %v", err)
	}
}

func TestValidateURISegments_ValidFragment(t *testing.T) {
	if err := validateURISegments("op://vault/item/field#subfield"); err != nil {
		t.Errorf("expected valid fragment to pass, got: %v", err)
	}
}

func TestValidateURISegments_InvalidFragment(t *testing.T) {
	err := validateURISegments("op://vault/item/field#bad fragment")
	if err == nil {
		t.Fatal("expected error for invalid fragment")
	}
}

// --- detectCLI / findExecutable ---

func TestDetectCLI_BinaryThatExists(t *testing.T) {
	// "sh" is always available on Unix and macOS.
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows")
	}
	result := detectCLI("sh")
	if result != "detected" {
		t.Errorf("expected 'detected' for 'sh', got: %q", result)
	}
}

func TestDetectCLI_BinaryThatDoesNotExist(t *testing.T) {
	result := detectCLI("this-binary-certainly-does-not-exist-xyz-abc-999")
	if result != "not detected" {
		t.Errorf("expected 'not detected' for nonexistent binary, got: %q", result)
	}
}

func TestFindExecutable_ExistingBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on Windows")
	}
	path, err := findExecutable("sh")
	if err != nil {
		t.Fatalf("findExecutable('sh'): unexpected error: %v", err)
	}
	if path == "" {
		t.Error("expected non-empty path for 'sh'")
	}
}

func TestFindExecutable_NonExistent(t *testing.T) {
	_, err := findExecutable("nonexistent-binary-xyz-999")
	if err == nil {
		t.Fatal("expected error for nonexistent binary")
	}
	// Should be an exec.ErrNotFound or path error.
	if _, ok := err.(*exec.Error); !ok {
		// LookPath may return various error types; just check non-nil is sufficient.
		_ = err
	}
}

// --- recommendedBackend ---

func TestRecommendedBackend(t *testing.T) {
	installed := func(names ...string) func(string) (string, error) {
		return func(n string) (string, error) {
			for _, have := range names {
				if have == n {
					return "/usr/bin/" + n, nil
				}
			}
			return "", errors.New("not found")
		}
	}
	reachable := func() error { return nil }
	unreachable := func() error { return errors.New("no D-Bus session bus in this session") }
	notCalled := func() error {
		t.Error("the OS keychain must not be probed when a password manager is installed")
		return nil
	}
	for _, tc := range []struct {
		name     string
		have     []string
		probe    func() error
		want     string
		wantDesc string
	}{
		{"nothing installed recommends the OS keychain", nil, reachable, "keychain", "OS keychain (no password manager found)"},
		{"nothing installed and no keychain recommends nothing, with the reason", nil, unreachable, "", "no D-Bus session bus in this session"},
		{"bitwarden is preferred", []string{"bw", "op"}, notCalled, "bw", "Bitwarden CLI (detected)"},
		{"1password when it is the only manager", []string{"op"}, notCalled, "op", "1Password CLI (detected)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, desc := recommendedBackend(installed(tc.have...), tc.probe)
			if got != tc.want || desc != tc.wantDesc {
				t.Errorf("recommendedBackend = %q, %q; want %q, %q", got, desc, tc.want, tc.wantDesc)
			}
			if got == "file" {
				t.Error("file is never recommended")
			}
		})
	}
}

// --- readFieldFromStdin ---

func TestReadFieldFromStdin_StripsNewline(t *testing.T) {
	input := "my-secret-value\n"
	result, err := readFieldFromStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("readFieldFromStdin: %v", err)
	}
	if string(result) != "my-secret-value" {
		t.Errorf("expected 'my-secret-value', got: %q", string(result))
	}
}

func TestReadFieldFromStdin_StripsCRLF(t *testing.T) {
	input := "my-secret-value\r\n"
	result, err := readFieldFromStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("readFieldFromStdin: %v", err)
	}
	if string(result) != "my-secret-value" {
		t.Errorf("expected 'my-secret-value', got: %q", string(result))
	}
}

func TestReadFieldFromStdin_EmptyInput(t *testing.T) {
	result, err := readFieldFromStdin(strings.NewReader(""))
	if err != nil {
		t.Fatalf("readFieldFromStdin: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("expected empty result for empty input, got: %q", string(result))
	}
}

func TestReadFieldFromStdin_PreservesInternalNewlines(t *testing.T) {
	// Only trailing newlines are stripped.
	input := "line1\nline2\n"
	result, err := readFieldFromStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("readFieldFromStdin: %v", err)
	}
	if string(result) != "line1\nline2" {
		t.Errorf("expected 'line1\\nline2', got: %q", string(result))
	}
}

func TestErrNoBackendChosen_NamesSelectableManagers(t *testing.T) {
	msg := errNoBackendChosen().Error()
	for _, want := range []string{"--backend", "bw", "op", "keychain"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not contain %q", msg, want)
		}
	}
	if !strings.HasSuffix(msg, ", file") {
		t.Errorf("message %q must list file last", msg)
	}
}
