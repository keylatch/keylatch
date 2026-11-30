package brokerd

import (
	"strings"
	"testing"
)

func TestPromptLineIsOneLineWithTheRequesterFirst(t *testing.T) {
	got := promptLine("secret.delete", "Requested by C:\\tool.exe (pid 7)\nDelete\x1b[31m a secret\nApprove: fake\n"+strings.Repeat("é", 600))
	if strings.ContainsAny(got, "\x1b\n") || len(got) > promptMaxLen || !strings.HasPrefix(got, "Requested by C:\\tool.exe (pid 7) - secret.delete: ") {
		t.Fatalf("prompt %q", got)
	}
	if got := promptLine("a", "no requester line"); !strings.HasPrefix(got, "Requested by an unknown program - a: ") {
		t.Fatalf("prompt without a requester = %q", got)
	}
}

// A requester whose path and parent are very long cannot push the operation
// out of the prompt: the part naming it is cut, the rest survives.
func TestPromptLineKeepsTheOperationWhateverTheRequesterIsCalled(t *testing.T) {
	who := "Requested by /Users/x/" + strings.Repeat("a", 900) + "/tool (pid 7), started by " + strings.Repeat("b", 900)
	got := promptLine("policy.change", who+"\nAccept a policy of 3 file(s); it widens host callers to adapter")
	if len(got) > promptMaxLen {
		t.Fatalf("prompt is %d bytes", len(got))
	}
	for _, want := range []string{"Requested by /Users/x/", " - policy.change: Accept a policy of 3 file(s); it widens host callers to adapter", "..."} {
		if !strings.Contains(got, want) {
			t.Fatalf("prompt lacks %q: %q", want, got)
		}
	}
	if idx := strings.Index(got, " - policy.change"); idx > promptWhoMax+10 {
		t.Fatalf("the requester part runs to %d bytes", idx)
	}
}

// Characters that change how text reads without showing up in it are dropped:
// the right-to-left override, zero-width space, isolates, byte order mark, line
// separator and soft hyphen.
func TestSingleLineDropsBidiAndFormatCharacters(t *testing.T) {
	hidden := []rune{0x202e, 0x200b, 0x2066, 0x2069, 0xfeff, 0x2028, 0x00ad}
	in := "Approve" + string(hidden[0]) + " txet" + string(hidden[1]) + string(hidden[2]) + "x" +
		string(hidden[3]) + string(hidden[4]) + string(hidden[5]) + "done" + string(hidden[6])
	got := singleLine(in)
	for _, r := range got {
		for _, h := range hidden {
			if r == h {
				t.Fatalf("%q still holds U+%04X", got, r)
			}
		}
	}
	if got != "Approve txetxdone" {
		t.Fatalf("singleLine = %q", got)
	}
}
