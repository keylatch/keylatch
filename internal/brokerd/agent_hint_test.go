package brokerd

import "testing"

// Only macOS can refuse the user's own process as an agent, so only it gets the
// hint, and its wording is what the user is told to do.
func TestAgentSessionHintWording(t *testing.T) {
	const want = "; while an agent session is live, run human-only commands from the terminal that launched it"
	if got := agentSessionHintFor("darwin"); got != want {
		t.Fatalf("macOS hint = %q", got)
	}
	for _, goos := range []string{"linux", "windows"} {
		if got := agentSessionHintFor(goos); got != "" {
			t.Fatalf("%s hint = %q, want none", goos, got)
		}
	}
}
