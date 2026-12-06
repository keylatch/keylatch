package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// starter is a daemonStart for a human at a terminal on a Mac whose vault asks for a password in each
// process, with keylatchd next to keylatch, and the spawns it was asked for.
type starter struct {
	daemonStart
	binDir string
	spawns []string
	envs   [][]string
	err    error
}

func newStarter(t *testing.T) *starter {
	t.Helper()
	dir := t.TempDir()
	s := &starter{binDir: dir}
	s.daemonStart = daemonStart{
		goos:              "darwin",
		promptsPerProcess: func(llmcontext.Lookup) bool { return true },
		interactive:       func() bool { return true },
		executable:        func() (string, error) { return filepath.Join(dir, "keylatch"), nil },
		trusted:           func(self string) (string, error) { return filepath.Join(filepath.Dir(self), "keylatchd"), nil },
		environ: func() []string {
			return []string{"HOME=/h", "KEYLATCH_LOCAL=1", "KEYLATCH_BROKER_STORE_FD=3", "PATH=/bin"}
		},
		start: func(binary string, environ []string, _ func() bool, _ time.Duration) error {
			s.spawns = append(s.spawns, binary)
			s.envs = append(s.envs, environ)
			return s.err
		},
	}
	return s
}

func TestDaemonStartRunsOnlyWhenEveryConditionHolds(t *testing.T) {
	var out bytes.Buffer
	s := newStarter(t)
	require.NoError(t, s.run(noEnv, &out))
	assert.Equal(t, []string{filepath.Join(s.binDir, "keylatchd")}, s.spawns)
	assert.Contains(t, out.String(), "names keylatchd")
	// The daemon is started with this process's environment minus what belongs to one session.
	assert.Equal(t, []string{"HOME=/h", "PATH=/bin"}, s.envs[0])

	for name, tc := range map[string]struct {
		tune   func(*starter)
		lookup llmcontext.Lookup
	}{
		"not macOS":                 {tune: func(s *starter) { s.goos = "linux" }},
		"windows":                   {tune: func(s *starter) { s.goos = "windows" }},
		"the vault does not prompt": {tune: func(s *starter) { s.promptsPerProcess = func(llmcontext.Lookup) bool { return false } }},
		"no terminal":               {tune: func(s *starter) { s.interactive = func() bool { return false } }},
		"an agent session":          {lookup: func(k string) string { return map[string]string{"KEYLATCH_AGENT_SESSION": "1"}[k] }},
		"a known agent harness":     {lookup: func(k string) string { return map[string]string{"CLAUDECODE": "1"}[k] }},
		"keylatchd is not trusted": {tune: func(s *starter) {
			s.trusted = func(string) (string, error) { return "", errors.New("writable by others") }
		}},
		"the executable is unknown": {tune: func(s *starter) { s.executable = func() (string, error) { return "", errors.New("x") } }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStarter(t)
			if tc.tune != nil {
				tc.tune(s)
			}
			lookup := tc.lookup
			if lookup == nil {
				lookup = noEnv
			}
			var out bytes.Buffer
			err := s.run(lookup, &out)
			assert.ErrorIs(t, err, control.ErrStartDeclined)
			assert.Empty(t, s.spawns, "a daemon was started")
			assert.Empty(t, out.String(), "something was said about a start that did not happen")
		})
	}
}

func TestDaemonStartReportsAStartThatFails(t *testing.T) {
	s := newStarter(t)
	s.err = errors.New("keylatchd did not answer in time")
	err := s.run(noEnv, &bytes.Buffer{})
	require.Error(t, err)
	assert.NotErrorIs(t, err, control.ErrStartDeclined, "a failed start is reported, not silently declined")
}

// The production starter starts nothing off macOS.
func TestProductionStarterDeclinesOffMacOS(t *testing.T) {
	if daemonStarter.goos == "darwin" {
		t.Skip("macOS")
	}
	assert.ErrorIs(t, StartInUserDaemon(noEnv, &bytes.Buffer{}), control.ErrStartDeclined)
}

// vaultPromptsPerProcess reads the configuration and the identity reference, never an identity.
func TestVaultPromptsPerProcess(t *testing.T) {
	dir := t.TempDir()
	krPath := filepath.Join(dir, "keyring.json")
	idPath := filepath.Join(dir, "identity")
	cfgPath := filepath.Join(dir, "config.json")
	blob, err := json.Marshal(keyring.KeyringFile{
		SchemaVersion: keyring.SchemaVersion, Algorithm: envelope.XChaCha20Poly1305, ActiveTerm: 1, KEKType: "age-env",
		Salt:  bytes32(),
		Terms: []keyring.TermRecord{{Term: 1, Status: keyring.TermActive, WrappedDEK: bytes32(), CreatedAt: "2026-01-01T00:00:00Z", KEKType: "age-env"}},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(krPath, blob, 0o600))
	require.NoError(t, os.WriteFile(idPath+".keyring", []byte(`{"store":"macos-keychain","account":"vault-0123456789abcdef"}`), 0o600))

	vars := map[string]string{"KEYLATCH_KEYRING_PATH": krPath, "KEYLATCH_KEYRING_IDENTITY_PATH": idPath, "KEYLATCH_CONFIG": cfgPath}
	lookup := func(k string) string { return vars[k] }
	save := func(backend string) {
		cfg := config.Default()
		cfg.Backend = backend
		require.NoError(t, config.Save(cfgPath, cfg))
	}

	save("file")
	assert.True(t, vaultPromptsPerProcess(lookup))
	save("op")
	assert.False(t, vaultPromptsPerProcess(lookup), "another backend opens no keyring")
	save("")
	assert.False(t, vaultPromptsPerProcess(lookup), "no backend named")
	vars["KEYLATCH_BACKEND"] = "file"
	assert.True(t, vaultPromptsPerProcess(lookup), "the backend named by the environment")
	save("file")
	vars["KEYLATCH_AGE_IDENTITY"] = filepath.Join(dir, "operator-identity")
	assert.False(t, vaultPromptsPerProcess(lookup), "an operator-supplied identity does not prompt")
}

func bytes32() []byte { return bytes.Repeat([]byte{9}, 32) }

// Through the thin client, with no daemon on the socket: a human at a terminal gets a daemon, an agent or
// a caller with no terminal never does, and the command is left to the local path.
func TestThinClientStartsADaemonOnlyForAHumanAtATerminal(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	for name, tc := range map[string]struct {
		vars        map[string]string
		interactive bool
		wantSpawn   bool
	}{
		"a human at a terminal":     {interactive: true, wantSpawn: true},
		"no terminal":               {interactive: false},
		"an agent session":          {vars: map[string]string{"KEYLATCH_AGENT_SESSION": "1"}, interactive: true},
		"an agent with no terminal": {vars: map[string]string{"KEYLATCH_AGENT_SESSION": "1"}},
		"a known harness":           {vars: map[string]string{"CLAUDECODE": "1"}, interactive: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStarter(t)
			s.interactive = func() bool { return tc.interactive }
			s.err = errors.New("stop here") // the daemon never comes up in this test
			prev := control.StartDaemon
			control.StartDaemon = s.run
			t.Cleanup(func() { control.StartDaemon = prev })

			vars := map[string]string{"KEYLATCH_SOCKET": sock}
			for k, v := range tc.vars {
				vars[k] = v
			}
			var out, errOut bytes.Buffer
			for _, args := range [][]string{{"connection", "list"}, {"run", "demo", "--action", "list"}, {"run", "demo", "--", "true"}} {
				_, handled := control.Handle(context.Background(), func(k string) string { return vars[k] }, args, control.IO{Out: &out, ErrOut: &errOut})
				assert.False(t, handled, "%v: nothing answered, so it runs locally", args)
			}
			if tc.wantSpawn {
				assert.Len(t, s.spawns, 3)
			} else {
				assert.Empty(t, s.spawns, "a daemon was started")
				assert.Empty(t, errOut.String())
			}
		})
	}
}

func TestDaemonEnvironmentDropsWhatBelongsToOneSession(t *testing.T) {
	in := []string{
		"HOME=/h", "PATH=/bin", "KEYLATCH_SOCKET=/s", "KEYLATCH_CONFIG_DIR=/c",
		"KEYLATCH_LOCAL=1", "KEYLATCH_BROKER_STORE_FD=3", "KEYLATCH_BROKER_STORE_NAME=file",
		"KEYLATCH_AGENT_SESSION=1", "CLAUDECODE=1", llmcontext.TicketEnv + "=t",
	}
	assert.Equal(t, []string{"HOME=/h", "PATH=/bin", "KEYLATCH_SOCKET=/s", "KEYLATCH_CONFIG_DIR=/c"}, daemonEnvironment(in))
}
