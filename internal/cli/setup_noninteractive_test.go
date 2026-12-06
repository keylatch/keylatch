package cli_test

// setup_noninteractive_test.go tests the flags of the guided setup.

import (
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupCommand(t *testing.T) *cobra.Command {
	t.Helper()
	for _, c := range cli.NewRootCommand().Commands() {
		if c.Name() == "setup" {
			return c
		}
	}
	require.FailNow(t, "setup command must be registered")
	return nil
}

// TestSetup_Flags_Registered verifies the flags that answer each prompt and
// that the two retired ones are gone, with no alias.
func TestSetup_Flags_Registered(t *testing.T) {
	t.Parallel()
	setupCmd := setupCommand(t)
	for _, name := range []string{"vault", "connect", "broker", "agents", "yes", "non-interactive", "from-env", "stdin-field", "force"} {
		assert.NotNil(t, setupCmd.Flags().Lookup(name), "setup must have --%s", name)
	}
	for _, name := range []string{"headless", "backend"} {
		assert.Nil(t, setupCmd.Flags().Lookup(name), "setup must not have --%s", name)
	}
}

func TestResolveStdinFields_Valid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input    []string
		expected map[string]string
	}{
		{
			input:    []string{"api_key=sk-abc123"},
			expected: map[string]string{"api_key": "sk-abc123"},
		},
		{
			input:    []string{"key=val", "other=v2"},
			expected: map[string]string{"key": "val", "other": "v2"},
		},
		{
			// Value containing "=" sign.
			input:    []string{"token=abc=def=ghi"},
			expected: map[string]string{"token": "abc=def=ghi"},
		},
		{
			input:    []string{},
			expected: map[string]string{},
		},
	}

	for _, tc := range cases {
		got, err := cli.ResolveStdinFields(tc.input)
		require.NoError(t, err)
		assert.Equal(t, tc.expected, got)
	}
}

// TestResolveStdinFields_Invalid verifies that malformed entries return errors.
func TestResolveStdinFields_Invalid(t *testing.T) {
	t.Parallel()

	badInputs := [][]string{
		{"noequals"},
		{"=nokey"},
	}

	for _, input := range badInputs {
		_, err := cli.ResolveStdinFields(input)
		assert.Error(t, err, "should error on malformed stdin-field: %v", input)
	}
}

func TestSetup_WizardFlagsRegistered(t *testing.T) {
	t.Parallel()

	root := cli.NewRootCommand()
	var setupCmd *cobra.Command
	for _, c := range root.Commands() {
		if c.Name() == "setup" {
			setupCmd = c
			break
		}
	}
	require.NotNil(t, setupCmd, "setup command must be registered")

	assert.NotNil(t, setupCmd.Flags().Lookup("advanced"),
		"setup must have --advanced flag")
	assert.NotNil(t, setupCmd.Flags().Lookup("no-daemon-start"),
		"setup must have --no-daemon-start flag")
	assert.Nil(t, setupCmd.Flags().Lookup("telemetry"),
		"setup must not have a --telemetry flag")
	assert.NotNil(t, setupCmd.Flags().Lookup("config"),
		"setup must have --config flag")
}

// TestSetup_NoDaemonStart_FlagDefault verifies that --no-daemon-start defaults to false.
func TestSetup_NoDaemonStart_FlagDefault(t *testing.T) {
	t.Parallel()

	root := cli.NewRootCommand()
	var setupCmd *cobra.Command
	for _, c := range root.Commands() {
		if c.Name() == "setup" {
			setupCmd = c
			break
		}
	}
	require.NotNil(t, setupCmd)

	f := setupCmd.Flags().Lookup("no-daemon-start")
	require.NotNil(t, f)
	assert.Equal(t, "false", f.DefValue, "--no-daemon-start must default to false")
}

// TestSetup_LongHelp_NamesTheSixSteps verifies that the steps are documented in
// the command's Long description.
func TestSetup_LongHelp_NamesTheSixSteps(t *testing.T) {
	t.Parallel()
	setupCmd := setupCommand(t)
	for _, step := range []string{"vault", "connect", "broker", "agents", "check", "try"} {
		assert.Contains(t, setupCmd.Long, step)
	}
}
