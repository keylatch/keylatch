package op_test

// tokenfile_test.go — the service account token from a secret file.

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/op"
	kexec "github.com/keylatch/keylatch/internal/exec"
)

const tokenFileCanary = "ops_KEYLATCH_CANARY_SERVICE_ACCOUNT_TOKEN_9d1e"

func writeTokenFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file modes")
	}
	p := filepath.Join(t.TempDir(), "op_token")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

func envWith(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func getItemRunner(t *testing.T) *kexec.MockRunner {
	t.Helper()
	fixture := testdataPath(t, "item_get_openrouter.json")
	key := argKey(fakeOpBin, "item", "get", "openrouter", "--vault=Keylatch", "--format=json")
	return makeRunner(key, kexec.MockResponse{Stdout: fixture})
}

func TestTokenFile_FromEnvVariable_InjectedViaChildEnvOnly(t *testing.T) {
	p := writeTokenFile(t, tokenFileCanary+"\n", 0o400)
	runner := getItemRunner(t)
	b, err := op.Open(op.Options{Bin: fakeOpBin, Runner: runner, Env: envWith(map[string]string{op.EnvTokenFile: p})})
	require.NoError(t, err)

	_, _, err = b.Get(context.Background(), "default/openrouter/api_key")
	require.NoError(t, err)

	calls := runner.CallsCopy()
	require.Len(t, calls, 1)
	assert.Equal(t, []string{"OP_SERVICE_ACCOUNT_TOKEN=" + tokenFileCanary}, calls[0].Env)
	for _, a := range calls[0].Args {
		assert.NotContains(t, a, tokenFileCanary)
	}
	assert.Empty(t, calls[0].Stdin)
}

func TestTokenFile_RotationPickedUpWithoutReopen(t *testing.T) {
	p := writeTokenFile(t, tokenFileCanary, 0o600)
	runner := getItemRunner(t)
	b, err := op.Open(op.Options{Bin: fakeOpBin, Runner: runner, Env: envWith(nil), TokenFile: p})
	require.NoError(t, err)
	err = b.Delete(context.Background(), "default/openrouter/api_key")
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(p, []byte(tokenFileCanary+"-rotated"), 0o600))
	err = b.Delete(context.Background(), "default/openrouter/api_key")
	require.NoError(t, err)

	calls := runner.CallsCopy()
	require.Len(t, calls, 2)
	assert.Equal(t, []string{"OP_SERVICE_ACCOUNT_TOKEN=" + tokenFileCanary + "-rotated"}, calls[1].Env)
}

func TestTokenFile_RefusesGroupOrOtherWritable(t *testing.T) {
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			p := writeTokenFile(t, tokenFileCanary, mode)
			_, err := op.Open(op.Options{Bin: fakeOpBin, Runner: getItemRunner(t), Env: envWith(nil), TokenFile: p})
			require.ErrorIs(t, err, op.ErrTokenFile)
			assert.NotContains(t, err.Error(), tokenFileCanary)
			assert.NotContains(t, err.Error(), p, "errors name the variable, not the path")
		})
	}
}

func TestTokenFile_RefusedWhenChangedAfterOpen(t *testing.T) {
	p := writeTokenFile(t, tokenFileCanary, 0o600)
	runner := getItemRunner(t)
	b, err := op.Open(op.Options{Bin: fakeOpBin, Runner: runner, Env: envWith(nil), TokenFile: p})
	require.NoError(t, err)
	require.NoError(t, os.Chmod(p, 0o622))
	_, _, err = b.Get(context.Background(), "default/openrouter/api_key")
	require.ErrorIs(t, err, op.ErrTokenFile)
	assert.Empty(t, runner.CallsCopy(), "op is not run with an unsafe token file")
}

func TestTokenFile_EmptyOrMissingOrDirectory(t *testing.T) {
	empty := writeTokenFile(t, "  \n", 0o600)
	b, err := op.Open(op.Options{Bin: fakeOpBin, Runner: getItemRunner(t), Env: envWith(nil), TokenFile: empty})
	require.NoError(t, err)
	_, _, err = b.Get(context.Background(), "default/openrouter/api_key")
	require.ErrorIs(t, err, op.ErrTokenFile)
	assert.Contains(t, err.Error(), "empty")

	_, err = op.Open(op.Options{Bin: fakeOpBin, Env: envWith(nil), TokenFile: filepath.Join(t.TempDir(), "missing")})
	require.ErrorIs(t, err, op.ErrTokenFile)

	_, err = op.Open(op.Options{Bin: fakeOpBin, Env: envWith(nil), TokenFile: t.TempDir()})
	require.ErrorIs(t, err, op.ErrTokenFile)
	assert.Contains(t, err.Error(), "not a regular file")
}

func TestTokenFile_AndEnvTokenTogetherRefused(t *testing.T) {
	p := writeTokenFile(t, tokenFileCanary, 0o400)
	_, err := op.Open(op.Options{Bin: fakeOpBin, Env: envWith(map[string]string{
		op.EnvTokenFile:            p,
		"OP_SERVICE_ACCOUNT_TOKEN": "env-canary-token",
	})})
	require.ErrorIs(t, err, op.ErrTokenFile)
	assert.NotContains(t, err.Error(), "env-canary-token")
}

func TestTokenFile_FactorySetting(t *testing.T) {
	p := writeTokenFile(t, tokenFileCanary, 0o400)
	factory, ok := backend.Default.Get("op")
	require.True(t, ok)
	_, err := factory(context.Background(), backend.BackendConfig{Name: "op", Settings: map[string]interface{}{
		"bin":                        fakeOpBin,
		"service_account_token_file": p,
		"env":                        func(string) string { return "" },
	}})
	require.NoError(t, err)

	require.NoError(t, os.Chmod(p, 0o666))
	_, err = factory(context.Background(), backend.BackendConfig{Name: "op", Settings: map[string]interface{}{
		"bin":                        fakeOpBin,
		"service_account_token_file": p,
		"env":                        func(string) string { return "" },
	}})
	require.ErrorIs(t, err, op.ErrTokenFile)
}
