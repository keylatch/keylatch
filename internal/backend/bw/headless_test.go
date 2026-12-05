package bw_test

// headless_test.go — login and unlock from secret files against the fake bw
// in tests/fakes/bw, session expiry, refused secret files and the in-memory
// session. Every value here is a canary.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/bw"
	kexec "github.com/keylatch/keylatch/internal/exec"
)

const (
	headlessCanaryClientID     = "user.KEYLATCH-CANARY-CLIENT-ID"
	headlessCanaryClientSecret = "KEYLATCH_CANARY_BW_CLIENT_SECRET_7f3a"
	headlessCanaryPassword     = "KEYLATCH_CANARY_BW_MASTER_PW_51c2"
	headlessCanaryValue        = "KEYLATCH_CANARY_STUB_API_KEY_0b9e44d1"
)

var (
	fakeBWOnce sync.Once
	fakeBWPath string
	errFakeBW  error
)

// buildFakeBW compiles tests/fakes/bw once per test binary.
func buildFakeBW(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake bw harness uses Unix file modes")
	}
	fakeBWOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fake-bw-")
		if err != nil {
			errFakeBW = err
			return
		}
		fakeBWPath = filepath.Join(dir, "bw")
		out, err := exec.Command("go", "build", "-o", fakeBWPath, "github.com/keylatch/keylatch/tests/fakes/bw").CombinedOutput()
		if err != nil {
			errFakeBW = errors.New(string(out))
		}
	})
	if errFakeBW != nil {
		t.Fatalf("build fake bw: %v", errFakeBW)
	}
	return fakeBWPath
}

type headlessFixture struct {
	bin       string
	dir       string
	configDir string
	log       string
	state     string
	files     bw.Headless
	env       map[string]string
}

func (f *headlessFixture) lookup(k string) string { return f.env[k] }

// newHeadlessFixture seeds a fake account with two canary items and writes
// the three secret files with mode 0400.
func newHeadlessFixture(t *testing.T) *headlessFixture {
	t.Helper()
	bin := buildFakeBW(t)
	dir := t.TempDir()
	f := &headlessFixture{
		bin:       bin,
		dir:       dir,
		configDir: filepath.Join(dir, "config"),
		log:       filepath.Join(dir, "bw.log"),
		state:     filepath.Join(dir, "fakebw", "state.json"),
	}
	require.NoError(t, os.MkdirAll(f.configDir, 0o700))
	seed := map[string]any{
		"client_id":     headlessCanaryClientID,
		"client_secret": headlessCanaryClientSecret,
		"password":      headlessCanaryPassword,
		"items": []map[string]any{
			{"id": "it-1", "name": "stub", "type": 1, "fields": []map[string]any{{"name": "api_key", "value": headlessCanaryValue, "type": 1}}},
			{"id": "it-2", "name": "other", "type": 1, "fields": []map[string]any{{"name": "api_key", "value": headlessCanaryValue + "-2", "type": 1}}},
		},
	}
	raw, err := json.Marshal(seed)
	require.NoError(t, err)
	seedPath := filepath.Join(dir, "seed.json")
	require.NoError(t, os.WriteFile(seedPath, raw, 0o600))

	secrets := filepath.Join(dir, "secrets")
	require.NoError(t, os.MkdirAll(secrets, 0o700))
	write := func(name, v string) string {
		p := filepath.Join(secrets, name)
		require.NoError(t, os.WriteFile(p, []byte(v+"\n"), 0o400))
		return p
	}
	f.files = bw.Headless{
		ClientIDFile:     write("bw_clientid", headlessCanaryClientID),
		ClientSecretFile: write("bw_clientsecret", headlessCanaryClientSecret),
		PasswordFile:     write("bw_password", headlessCanaryPassword),
	}
	f.env = map[string]string{
		bw.EnvClientIDFile:        f.files.ClientIDFile,
		bw.EnvClientSecretFile:    f.files.ClientSecretFile,
		bw.EnvPasswordFile:        f.files.PasswordFile,
		"KEYLATCH_CONFIG_DIR":     f.configDir,
		"KEYLATCH_BW_SESSION_DIR": filepath.Join(f.configDir, "sessions"),
	}
	// The fake runs as a child of DefaultRunner, which inherits this
	// process's environment.
	t.Setenv("FAKE_BW_STATE", f.state)
	t.Setenv("FAKE_BW_SEED", seedPath)
	t.Setenv("FAKE_BW_LOG", f.log)
	t.Setenv("BW_SESSION", "")
	return f
}

func (f *headlessFixture) open(t *testing.T, opts bw.Options) *bw.BitwardenBackend {
	t.Helper()
	opts.Bin = f.bin
	if opts.Env == nil {
		opts.Env = f.lookup
	}
	b, err := bw.Open(opts)
	require.NoError(t, err)
	return b
}

func (f *headlessFixture) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(f.log)
	require.NoError(t, err)
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func countCalls(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestHeadless_LoginAndUnlockAgainstFakeBW(t *testing.T) {
	f := newHeadlessFixture(t)
	b := f.open(t, bw.Options{})

	val, meta, err := b.Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)
	assert.Equal(t, headlessCanaryValue, string(val))
	assert.Equal(t, "bw", meta.Backend)

	calls := f.calls(t)
	assert.Equal(t, 1, countCalls(calls, "login --apikey"))
	assert.Equal(t, 1, countCalls(calls, "unlock --raw --passwordfile"))

	// A second read reuses the in-memory session.
	_, err = b.List(context.Background(), "")
	require.NoError(t, err)
	assert.Equal(t, 1, countCalls(f.calls(t), "unlock"))

	// Nothing about the session reaches the config directory.
	assertNoFiles(t, f.configDir)
}

func TestHeadless_SecondProcessSkipsLogin(t *testing.T) {
	f := newHeadlessFixture(t)
	_, _, err := f.open(t, bw.Options{}).Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)

	// A new backend (the next `docker exec`) finds the CLI logged in and
	// only unlocks.
	_, _, err = f.open(t, bw.Options{}).Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)
	calls := f.calls(t)
	assert.Equal(t, 1, countCalls(calls, "login"))
	assert.Equal(t, 2, countCalls(calls, "unlock"))
}

func TestHeadless_ReUnlocksAfterSessionExpiry(t *testing.T) {
	f := newHeadlessFixture(t)
	b := f.open(t, bw.Options{})
	_, _, err := b.Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)

	// Expire the session the backend holds, as a timeout or `bw lock` would.
	out, err := exec.Command(f.bin, "lock").CombinedOutput()
	require.NoError(t, err, string(out))

	val, _, err := b.Get(context.Background(), "default/other/api_key")
	require.NoError(t, err)
	assert.Equal(t, headlessCanaryValue+"-2", string(val))
	calls := f.calls(t)
	assert.Equal(t, 2, countCalls(calls, "unlock"), "one unlock at start, one after the expiry")
	assert.Equal(t, 1, countCalls(calls, "login"), "the API key login is not repeated")
	assertNoFiles(t, f.configDir)
}

func TestHeadless_SetCreatesItemWithInMemorySession(t *testing.T) {
	f := newHeadlessFixture(t)
	b := f.open(t, bw.Options{})
	require.NoError(t, b.Set(context.Background(), "default/newsvc/token", []byte(headlessCanaryValue+"-new"), backend.Meta{}))
	val, _, err := b.Get(context.Background(), "default/newsvc/token")
	require.NoError(t, err)
	assert.Equal(t, headlessCanaryValue+"-new", string(val))
	assertNoFiles(t, f.configDir)
}

func TestHeadless_ConfiguresServerBeforeLogin(t *testing.T) {
	f := newHeadlessFixture(t)
	b := f.open(t, bw.Options{Server: "https://vw.example.test"})
	_, _, err := b.Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)
	calls := f.calls(t)
	require.GreaterOrEqual(t, len(calls), 3)
	assert.Equal(t, "status", calls[0])
	assert.Equal(t, "config server", calls[1])
	assert.Equal(t, "login --apikey", calls[2])
}

func TestHeadless_RefusesGroupWritableSecretFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o420, 0o402, 0o660, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			f := newHeadlessFixture(t)
			require.NoError(t, os.Chmod(f.files.ClientSecretFile, mode))
			_, err := bw.Open(bw.Options{Bin: f.bin, Env: f.lookup})
			require.ErrorIs(t, err, bw.ErrHeadlessConfig)
			assert.Contains(t, err.Error(), bw.EnvClientSecretFile)
			assert.NotContains(t, err.Error(), headlessCanaryClientSecret)
			assert.NotContains(t, err.Error(), f.files.ClientSecretFile, "errors name the variable, not the path")
		})
	}
}

func TestHeadless_RefusesFileChangedAfterOpen(t *testing.T) {
	f := newHeadlessFixture(t)
	b := f.open(t, bw.Options{})
	require.NoError(t, os.Chmod(f.files.PasswordFile, 0o622))
	_, _, err := b.Get(context.Background(), "default/stub/api_key")
	require.ErrorIs(t, err, bw.ErrHeadlessConfig)
	_, statErr := os.Stat(f.log)
	assert.True(t, os.IsNotExist(statErr), "no bw call is made with an unsafe secret file")
}

func TestHeadless_RefusesIncompleteOrMissingFiles(t *testing.T) {
	f := newHeadlessFixture(t)

	_, err := bw.Open(bw.Options{Bin: f.bin, Env: func(string) string { return "" }, Headless: bw.Headless{PasswordFile: f.files.PasswordFile}})
	require.ErrorIs(t, err, bw.ErrHeadlessConfig)
	assert.Contains(t, err.Error(), bw.EnvClientIDFile)

	_, err = bw.Open(bw.Options{Bin: f.bin, Env: func(string) string { return "" }, Headless: bw.Headless{
		ClientIDFile: f.files.ClientIDFile, ClientSecretFile: filepath.Join(f.dir, "missing"), PasswordFile: f.files.PasswordFile,
	}})
	require.ErrorIs(t, err, bw.ErrHeadlessConfig)

	_, err = bw.Open(bw.Options{Bin: f.bin, Env: func(string) string { return "" }, Headless: bw.Headless{
		ClientIDFile: f.files.ClientIDFile, ClientSecretFile: f.dir, PasswordFile: f.files.PasswordFile,
	}})
	require.ErrorIs(t, err, bw.ErrHeadlessConfig)
	assert.Contains(t, err.Error(), "not a regular file")
}

func TestHeadless_EmptySecretFileRefusedAtLogin(t *testing.T) {
	f := newHeadlessFixture(t)
	require.NoError(t, os.Chmod(f.files.ClientIDFile, 0o600))
	require.NoError(t, os.WriteFile(f.files.ClientIDFile, []byte("\n"), 0o600))
	b := f.open(t, bw.Options{})
	_, _, err := b.Get(context.Background(), "default/stub/api_key")
	require.ErrorIs(t, err, bw.ErrHeadlessConfig)
	assert.Contains(t, err.Error(), "empty")
}

func TestHeadless_WrongCredentialsAreLocked(t *testing.T) {
	t.Run("api key", func(t *testing.T) {
		f := newHeadlessFixture(t)
		require.NoError(t, os.Chmod(f.files.ClientSecretFile, 0o600))
		require.NoError(t, os.WriteFile(f.files.ClientSecretFile, []byte("wrong-canary"), 0o600))
		_, _, err := f.open(t, bw.Options{}).Get(context.Background(), "default/stub/api_key")
		require.ErrorIs(t, err, backend.ErrLocked)
		assert.Contains(t, err.Error(), "login --apikey was refused")
		assert.NotContains(t, err.Error(), "wrong-canary")
	})
	t.Run("master password", func(t *testing.T) {
		f := newHeadlessFixture(t)
		require.NoError(t, os.Chmod(f.files.PasswordFile, 0o600))
		require.NoError(t, os.WriteFile(f.files.PasswordFile, []byte("wrong-canary-pw"), 0o600))
		_, _, err := f.open(t, bw.Options{}).Get(context.Background(), "default/stub/api_key")
		require.ErrorIs(t, err, backend.ErrLocked)
		assert.Contains(t, err.Error(), bw.EnvPasswordFile)
		assert.NotContains(t, err.Error(), "wrong-canary-pw")
	})
}

func TestHeadless_IgnoresAmbientSessionAndCache(t *testing.T) {
	f := newHeadlessFixture(t)
	f.env["BW_SESSION"] = "ambient-session-canary"
	runner := &kexec.MockRunner{Responses: map[string]kexec.MockResponse{
		argKey(fakeBWBin, "status"): {Stdout: []byte(`{"status":"locked"}`)},
		argKey(fakeBWBin, "unlock", "--raw", "--passwordfile", f.files.PasswordFile): {Stdout: []byte("mem-session\n")},
		argKey(fakeBWBin, "get", "item", "stub"):                                     {Stdout: []byte(`{"id":"it-1","name":"stub","fields":[{"name":"api_key","value":"v-canary-123","type":1}]}`)},
	}}
	b, err := bw.Open(bw.Options{Bin: fakeBWBin, Runner: runner, Env: f.lookup})
	require.NoError(t, err)
	_, _, err = b.Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)

	calls := runner.CallsCopy()
	require.Len(t, calls, 3)
	assert.Equal(t, []string{"BW_SESSION=mem-session"}, calls[2].Env)
	for _, c := range calls {
		assert.NotContains(t, strings.Join(c.Env, " "), "ambient-session-canary")
		assert.Empty(t, c.Stdin, "the master password is never piped by keylatch")
	}
}

func TestHeadless_APIKeyOnlyInChildEnvironment(t *testing.T) {
	f := newHeadlessFixture(t)
	runner := &kexec.MockRunner{Responses: map[string]kexec.MockResponse{
		argKey(fakeBWBin, "status"): {Stdout: []byte(`{"status":"unauthenticated"}`)},
		argKey(fakeBWBin, "unlock", "--raw", "--passwordfile", f.files.PasswordFile): {Stdout: []byte("mem-session")},
		argKey(fakeBWBin, "list", "items", "--search=keylatch"):                      {Stdout: []byte(`[]`)},
	}}
	b, err := bw.Open(bw.Options{Bin: fakeBWBin, Runner: runner, Env: f.lookup})
	require.NoError(t, err)
	_, err = b.List(context.Background(), "")
	require.NoError(t, err)

	var login *kexec.MockCall
	for i, c := range runner.CallsCopy() {
		joined := strings.Join(c.Args, " ")
		for _, secret := range []string{headlessCanaryClientID, headlessCanaryClientSecret, headlessCanaryPassword} {
			assert.NotContains(t, joined, secret, "no secret in argv")
			assert.NotContains(t, string(c.Stdin), secret, "no secret on stdin")
		}
		if joined == "login --apikey" {
			cp := runner.CallsCopy()[i]
			login = &cp
		}
	}
	require.NotNil(t, login)
	assert.Contains(t, login.Env, "BW_CLIENTID="+headlessCanaryClientID)
	assert.Contains(t, login.Env, "BW_CLIENTSECRET="+headlessCanaryClientSecret)
	assert.Contains(t, login.Env, "BW_NOINTERACTION=true")
}

func TestHeadless_LockedAfterReUnlockGivesGuidance(t *testing.T) {
	f := newHeadlessFixture(t)
	runner := &kexec.MockRunner{Responses: map[string]kexec.MockResponse{
		argKey(fakeBWBin, "status"): {Stdout: []byte(`{"status":"locked"}`)},
		argKey(fakeBWBin, "unlock", "--raw", "--passwordfile", f.files.PasswordFile): {Stdout: []byte("mem-session")},
		argKey(fakeBWBin, "get", "item", "stub"):                                     {Stderr: []byte("Vault is locked."), ExitCode: 1},
	}}
	b, err := bw.Open(bw.Options{Bin: fakeBWBin, Runner: runner, Env: f.lookup})
	require.NoError(t, err)
	_, _, err = b.Get(context.Background(), "default/stub/api_key")
	require.ErrorIs(t, err, backend.ErrLocked)
	assert.Contains(t, err.Error(), "headless unlock")
	unlocks := 0
	for _, c := range runner.CallsCopy() {
		if len(c.Args) > 0 && c.Args[0] == "unlock" {
			unlocks++
		}
	}
	assert.Equal(t, 2, unlocks, "one retry, not a loop")
}

func TestHeadless_StatusFailures(t *testing.T) {
	f := newHeadlessFixture(t)
	for name, resp := range map[string]kexec.MockResponse{
		"exit":   {ExitCode: 3},
		"decode": {Stdout: []byte("not json")},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &kexec.MockRunner{Responses: map[string]kexec.MockResponse{argKey(fakeBWBin, "status"): resp}}
			b, err := bw.Open(bw.Options{Bin: fakeBWBin, Runner: runner, Env: f.lookup})
			require.NoError(t, err)
			_, err = b.List(context.Background(), "")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "bw status")
		})
	}
}

func TestHeadless_FactorySettings(t *testing.T) {
	f := newHeadlessFixture(t)
	factory, ok := backend.Default.Get("bw")
	require.True(t, ok)
	t.Setenv("PATH", filepath.Dir(f.bin))
	b, err := factory(context.Background(), backend.BackendConfig{Name: "bw", Settings: map[string]interface{}{
		"client_id_file":     f.files.ClientIDFile,
		"client_secret_file": f.files.ClientSecretFile,
		"password_file":      f.files.PasswordFile,
		"env":                func(string) string { return "" },
	}})
	require.NoError(t, err)
	val, _, err := b.Get(context.Background(), "default/stub/api_key")
	require.NoError(t, err)
	assert.Equal(t, headlessCanaryValue, string(val))
}

func TestHeadless_DisabledWithoutFiles(t *testing.T) {
	assert.False(t, bw.Headless{}.Enabled())
	assert.True(t, bw.Headless{PasswordFile: "/x"}.Enabled())
}

// assertNoFiles fails when anything but empty directories exists under dir.
func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			t.Errorf("unexpected file %s: headless mode must not write a session", p)
		}
		return nil
	}))
}
