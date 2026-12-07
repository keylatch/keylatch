package redact

import (
	"bytes"
	"testing"
)

func TestBodyCompiledMatchesBody(t *testing.T) {
	patterns := []string{`ticket-[0-9]+`, `(`, `acct_[a-z]+`}
	in := []byte(`{"note":"ticket-42 for acct_bob","api_key":"abcdefghijkl"}`)
	want := Body("github", in, ProfileStrict, patterns)
	got := BodyCompiled("github", in, ProfileStrict, CompilePatterns(patterns))
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if bytes.Contains(got, []byte("ticket-42")) {
		t.Fatalf("route pattern not applied: %q", got)
	}
	if n := len(CompilePatterns(patterns)); n != 2 {
		t.Fatalf("compiled %d patterns, want the 2 valid ones", n)
	}
}
