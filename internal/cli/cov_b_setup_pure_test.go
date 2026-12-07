package cli

// Hermetic tests of the stdin field reader that setup and connection add share.

import (
	"strings"
	"testing"
)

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
