package gatewayctl

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/presence"
)

type fakeMethod struct{ err error }

func (fakeMethod) Name() string { return "fake" }
func (f fakeMethod) Confirm(context.Context, presence.Action, string) error {
	return f.err
}

func noAncestors() []llmcontext.Process { return nil }

func TestPlatformApproverNeedsAPlatformPrompt(t *testing.T) {
	cases := map[string]struct {
		platform presence.Method
		want     error
	}{
		"no prompt on this system": {nil, ErrPresenceUnavailable},
		"prompt cannot run here":   {fakeMethod{presence.ErrUnavailable}, ErrPresenceUnavailable},
		"person declines":          {fakeMethod{errors.New("cancelled")}, presence.ErrDenied},
		"person approves":          {fakeMethod{nil}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := platformApprover(tc.platform, noAncestors)(context.Background(), presence.ActionGatewayToken, "Allow gateway token")
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPlatformApproverRefusesUnderAnAgent(t *testing.T) {
	agent := func() []llmcontext.Process { return []llmcontext.Process{{PID: 1, Names: []string{"claude"}}} }
	err := platformApprover(fakeMethod{nil}, agent)(context.Background(), presence.ActionGatewayToken, "Allow gateway token")
	if !errors.Is(err, presence.ErrAgentTerminal) {
		t.Fatalf("error = %v, want ErrAgentTerminal", err)
	}
}

func TestMatchesGatewayReadsPathsWithSpaces(t *testing.T) {
	cases := []struct {
		exe  string
		args []string
		want bool
	}{
		{"/Applications/Key Latch/keylatchd", []string{"gateway", "up"}, true},
		{`C:\Program Files\Key Latch\keylatch.exe`, []string{"gateway", "up"}, true},
		{"/usr/local/bin/keylatch", []string{"gateway", "up"}, true},
		{"/usr/local/bin/keylatch", []string{"ui"}, false},
		{"/usr/local/bin/keylatch", nil, false},
		{"/usr/bin/vim", []string{"gateway", "keylatch"}, false},
		{"/home/me/keylatch/bin/vim", []string{"gateway"}, false},
	}
	for _, tc := range cases {
		if got := matchesGateway(tc.exe, tc.args); got != tc.want {
			t.Errorf("matchesGateway(%q, %q) = %v, want %v", tc.exe, tc.args, got, tc.want)
		}
	}
}

func TestClipBoundsAndFlattensAnError(t *testing.T) {
	got := clip("first line\n\n  second line  \n" + strings.Repeat("x", 1000))
	if strings.Contains(got, "\n") {
		t.Errorf("clip kept a line break: %q", got)
	}
	if !strings.HasPrefix(got, "first line / second line / x") {
		t.Errorf("clip = %.60q", got)
	}
	if n := len([]rune(got)); n > maxErrorLen+1 {
		t.Errorf("clip kept %d runes", n)
	}
}
