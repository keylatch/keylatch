package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/onboarding"
)

func TestSetupConnect_NonInteractive(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		connected []string
		selfErr   error
		wantArgs  []string
		wantStdin string
		noEnv     bool
		code      string
	}{
		{name: "key from one --stdin-field", args: []string{"--connect", "openrouter", "--stdin-field", "api_key=placeholder-value"},
			wantArgs: []string{"connection", "add", "openrouter", "--non-interactive", "-f", "api_key=@-"}, wantStdin: "placeholder-value"},
		{name: "key from the environment", args: []string{"--connect", "openrouter", "--from-env"},
			wantArgs: []string{"connection", "add", "openrouter", "--non-interactive", "--from-env"}},
		{name: "the environment lacks the key", args: []string{"--connect", "openrouter", "--from-env"}, noEnv: true, code: "connect_key_missing"},
		{name: "no source for the key", args: []string{"--connect", "openrouter"}, code: "input_required"},
		{name: "several stdin fields", args: []string{"--connect", "openrouter", "--stdin-field", "a=1", "--stdin-field", "b=2"}, code: "setup_flag"},
		{name: "unknown provider", args: []string{"--connect", "no-such-provider", "--from-env"}, code: "provider_unknown"},
		{name: "verify fails", args: []string{"--connect", "openrouter", "--from-env"}, selfErr: errors.New("exit status 5"), code: "connect_verify_failed"},
		{name: "another provider is connected", args: []string{"--connect", "openrouter", "--from-env"}, connected: []string{"anthropic"},
			wantArgs: []string{"connection", "add", "openrouter", "--non-interactive", "--from-env"}},
		{name: "already connected", args: []string{"--connect", "openrouter", "--from-env"}, connected: []string{"openrouter"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			s.selfErr, s.connected = tc.selfErr, tc.connected
			if !tc.noEnv {
				t.Setenv("OPENROUTER_API_KEY", "placeholder-value")
			}
			args := append([]string{"setup", "--non-interactive", "--broker=no", "--vault", "1password"}, tc.args...)
			_, stderr, err := cbRun(t, args...)
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n, stderr)
				assert.Equal(t, tc.code, n.Code)
				nextOf(t, err)
				assert.NotContains(t, err.Error(), "placeholder-value")
				return
			}
			require.NoError(t, err, stderr)
			if tc.wantArgs == nil {
				assert.Empty(t, s.calls, "a connection that exists is not added again")
				return
			}
			require.Len(t, s.calls, 1)
			assert.Equal(t, tc.wantArgs, s.calls[0].args)
			assert.Equal(t, tc.wantStdin, s.calls[0].stdin)
			for _, a := range s.calls[0].args {
				assert.NotContains(t, a, "placeholder-value", "the key never goes on a command line")
			}
		})
	}
}

func TestSetupConnect_PlaceholderProvidersSayNoTokenReachesTheCommand(t *testing.T) {
	for _, provider := range []string{"gcp", "azure", "oauth-refresh"} {
		t.Run(provider, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			stdout, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password", "--connect", provider, "--from-env")
			require.NoError(t, err, stderr)
			require.Len(t, s.calls, 1)
			all := stdout + stderr
			assert.Contains(t, all, onboarding.MintedHint)
			assert.Contains(t, all, "the token never reaches the command")
			lower := strings.ToLower(all)
			assert.NotContains(t, lower, "receives a real token")
			assert.NotContains(t, lower, "receives the token")
		})
	}
	assert.True(t, mintedProvider("gcp") && mintedProvider("azure") && mintedProvider("oauth-refresh"))
	assert.False(t, mintedProvider("openrouter"))
}

func TestSetupConnect_InteractiveSearchesTheCatalog(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantArgs []string
		skipped  bool
	}{
		{name: "typo still finds the provider", input: "1\nopenrouterr\n1\nn\n", wantArgs: []string{"connection", "add", "openrouter"}},
		{name: "a reference to an existing vault item", input: "1\nopenrouter\n1\ny\nop://Private/openrouter/api_key\n", wantArgs: []string{"connection", "add", "openrouter", "--provider-ref", "api_key=op://Private/openrouter/api_key"}},
		{name: "cancel skips the step", input: "1\n\n", skipped: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := stubSetup(t, readyOP)
			cbScriptStdin(t, tc.input)
			stdout, stderr, _ := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
			if tc.skipped {
				assert.Contains(t, stdout, "Provider skipped")
				assert.Empty(t, s.calls)
				return
			}
			require.NotEmpty(t, s.calls, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			assert.Equal(t, tc.wantArgs, s.calls[0].args)
			assert.Contains(t, stdout, "Provider connected.")
		})
	}
}
