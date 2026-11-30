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
