package cli

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/onboarding"
)

func TestSetupVault_NonInteractive(t *testing.T) {
	cases := []struct {
		name    string
		state   vaultState
		args    []string
		backend string
		code    string
	}{
		{name: "1password signed in", state: readyOP, args: []string{"--vault", "1password"}, backend: "op"},
		{name: "bitwarden signed in", state: readyBW, args: []string{"--vault", "bitwarden"}, backend: "bw"},
		{name: "vault names are case-insensitive", state: readyBW, args: []string{"--vault", "Bitwarden"}, backend: "bw"},
		{name: "bitwarden missing", state: vaultState{}, args: []string{"--vault", "bitwarden"}, code: "vault_not_found"},
		{name: "1password missing", state: vaultState{}, args: []string{"--vault", "1password"}, code: "vault_not_found"},
		{name: "bitwarden locked", state: vaultState{BWFound: true, BWErr: errors.New("locked")}, args: []string{"--vault", "bitwarden"}, code: "vault_locked"},
		{name: "keychain unavailable", state: noVault, args: []string{"--vault", "keychain"}, code: "keychain_unavailable"},
		{name: "unknown vault", state: readyOP, args: []string{"--vault", "file"}, code: "vault_unknown"},
		{name: "retired alias is unknown", state: readyOP, args: []string{"--vault", "op"}, code: "vault_unknown"},
		{name: "no vault and no --yes", state: readyOP, args: nil, code: "input_required"},
		{name: "--yes never picks a signed-in bitwarden", state: readyBW, args: []string{"--yes"}, backend: "keychain"},
		{name: "--yes never picks a signed-in 1password", state: readyOP, args: []string{"--yes"}, backend: "keychain"},
		{name: "--yes falls back to the OS keychain", state: noVault, args: []string{"--yes"}, code: "keychain_unavailable"},
		{name: "--server needs bitwarden", state: readyOP, args: []string{"--vault", "1password", "--server", "https://vault.example"}, code: "setup_flag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubSetup(t, tc.state)
			dir := os.Getenv("KEYLATCH_CONFIG_DIR")
			args := append([]string{"setup", "--broker=no", "--no-daemon-start"}, tc.args...)
			if len(tc.args) == 0 || tc.args[0] != "--yes" {
				args = append(args, "--non-interactive")
			}
			_, stderr, err := cbRun(t, args...)
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n, stderr)
				assert.Equal(t, tc.code, n.Code)
				nextOf(t, err)
				return
			}
			require.NoError(t, err, stderr)
			assert.Equal(t, tc.backend, cbLoadConfig(t, dir).Backend)
			var res setupResult
			require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res), stderr)
			assert.True(t, res.OK)
			assert.Equal(t, "created", res.Policy)
		})
	}
}

func TestSetupVault_BitwardenOptionsAreStored(t *testing.T) {
	stubSetup(t, readyBW)
	dir := os.Getenv("KEYLATCH_CONFIG_DIR")
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "bitwarden",
		"--server", "https://vault.example.test", "--organization-id", "org-1", "--namespace", "work=team")
	require.NoError(t, err, stderr)
	cfg := cbLoadConfig(t, dir)
	require.NotNil(t, cfg.BW)
	assert.Equal(t, "https://vault.example.test", cfg.BW.Server)
	assert.Equal(t, "org-1", cfg.BW.OrganizationID)
	assert.Equal(t, "team", cfg.BW.Namespaces["work"])
}

func TestSetupVault_InteractiveOffersTheThreeVaultsInOrder(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		state   vaultState
		backend string
		code    string
		want    string
	}{
		{name: "number 2 is 1Password", input: "2\n", state: readyOP, backend: "op"},
		{name: "number 3 is Bitwarden", input: "3\n", state: readyBW, backend: "bw"},
		{name: "the id works", input: "bitwarden\n", state: readyBW, backend: "bw"},
		{name: "Enter takes the signed-in vault", input: "\n", state: readyBW, backend: "bw", want: "Bitwarden (default)"},
		{name: "keychain unavailable", input: "3\n", state: noVault, code: "keychain_unavailable"},
		{name: "closed input", input: "", state: readyOP, code: "input_required"},
		{name: "not signed in, sign-in declined", input: "3\nn\n", state: vaultState{BWFound: true, BWErr: errors.New("locked")}, code: "vault_locked"},
		{name: "tool missing", input: "2\n", state: vaultState{}, code: "vault_not_found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubSetup(t, tc.state)
			dir := os.Getenv("KEYLATCH_CONFIG_DIR")
			cbScriptStdin(t, tc.input)
			out, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
			i1, i2, i3 := strings.Index(out, "OS keychain"), strings.Index(out, "1Password"), strings.Index(out, "Bitwarden")
			if tc.state.KeychainErr == nil {
				require.True(t, 0 <= i1 && i1 < i2 && i2 < i3, "order of the choices:\n%s", out)
			} else {
				j1, j2, j3 := strings.Index(out, "1) 1Password"), strings.Index(out, "2) Bitwarden"), strings.Index(out, "3) OS keychain")
				require.True(t, 0 <= j1 && j1 < j2 && j2 < j3, "the keychain comes last when it cannot be used:\n%s", out)
			}
			if tc.want != "" {
				assert.Contains(t, out, tc.want)
			}
			if tc.code != "" {
				var n *onboarding.NextStepError
				require.ErrorAs(t, err, &n, stderr)
				assert.Equal(t, tc.code, n.Code)
				nextOf(t, err)
				return
			}
			require.NoError(t, err, stderr)
			assert.Equal(t, tc.backend, cbLoadConfig(t, dir).Backend)
		})
	}
}

func TestSetupVault_RerunShowsTheStepDone(t *testing.T) {
	stubSetup(t, readyOP)
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password")
	require.NoError(t, err, stderr)
	_, stderr, err = cbRun(t, "setup", "--non-interactive", "--broker=no")
	require.NoError(t, err, stderr)
	assert.Contains(t, stderr, "[done] Choose a vault")
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.Equal(t, onboarding.StatusDone, res.Steps[0].Status)
}

func TestSetupVault_ConfiguredButNotSignedInFailsTheProbe(t *testing.T) {
	stubSetup(t, readyOP)
	_, stderr, err := cbRun(t, "setup", "--non-interactive", "--broker=no", "--vault", "1password")
	require.NoError(t, err, stderr)
	detectVaults = func(*cobra.Command, string) vaultState {
		return vaultState{OPFound: true, OPErr: errors.New("not signed in")}
	}
	_, _, err = cbRun(t, "setup", "--non-interactive", "--broker=no")
	var n *onboarding.NextStepError
	require.ErrorAs(t, err, &n)
	assert.Equal(t, "vault_locked", n.Code)
}

// TestSetupVault_OSKeychainCompletesNonInteractively runs the real OS keychain
// path: a Secret Service provider on Linux, Credential Manager on Windows, the
// login keychain on macOS. It runs where the job has prepared one.
func TestSetupVault_OSKeychainCompletesNonInteractively(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_OS_KEYSTORE") == "" {
		t.Skip("set KEYLATCH_TEST_OS_KEYSTORE=1 where an OS keychain is available")
	}
	realHome := os.Getenv("HOME")
	cbIsolate(t)
	if runtime.GOOS == "darwin" {
		useDefaultKeychainUnderHome(t, realHome, os.Getenv("HOME"))
	}
	dir := os.Getenv("KEYLATCH_CONFIG_DIR")
	_, stderr, err := cbRun(t, "setup", "--vault", "keychain", "--broker=no", "--no-daemon-start", "--non-interactive")
	require.NoError(t, err, stderr)
	assert.Equal(t, "keychain", cbLoadConfig(t, dir).Backend)
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res))
	assert.True(t, res.OK)
	assert.Equal(t, "keychain", res.Vault)
}

// useDefaultKeychainUnderHome makes the default keychain of the account's own home the
// default keychain under home as well. macOS finds the keychain search list and the
// default keychain through HOME, so a test that runs with a scratch HOME sees none
// unless they are set there too.
func useDefaultKeychainUnderHome(t *testing.T, realHome, home string) {
	t.Helper()
	security := func(home string, args ...string) string {
		cmd := exec.Command("security", args...)
		cmd.Env = append(os.Environ(), "HOME="+home)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "security %s: %s", strings.Join(args, " "), out)
		return strings.TrimSpace(string(out))
	}
	keychain := strings.Trim(security(realHome, "default-keychain", "-d", "user"), `"`)
	require.NotEmpty(t, keychain, "the account has no default keychain")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Library", "Preferences"), 0o700))
	security(home, "list-keychains", "-d", "user", "-s", keychain)
	security(home, "default-keychain", "-d", "user", "-s", keychain)
	t.Logf("default keychain under the test's HOME: %s; search list: %s",
		security(home, "default-keychain", "-d", "user"), security(home, "list-keychains", "-d", "user"))
}

func TestSetupVault_NoKeyringOffersPasswordManagersFirst(t *testing.T) {
	stubSetup(t, vaultState{KeychainErr: errors.New("no keyring"), BWFound: true, BWReady: true})
	cbScriptStdin(t, "\n")
	out, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	assert.Contains(t, out, "Bitwarden (default)")
	assert.Equal(t, "bw", cbLoadConfig(t, os.Getenv("KEYLATCH_CONFIG_DIR")).Backend)
}
