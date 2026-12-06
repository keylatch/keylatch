package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// fakeTokenStore records what `--save` and revoke do to the backend.
type fakeTokenStore struct {
	mu      sync.Mutex
	entries map[string]string
	setErr  error
}

func (f *fakeTokenStore) Set(_ context.Context, path string, value []byte, _ backend.Meta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return f.setErr
	}
	f.entries[path] = string(value)
	return nil
}

func (f *fakeTokenStore) Delete(_ context.Context, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.entries[path]; !ok {
		return backend.ErrNotFound
	}
	delete(f.entries, path)
	return nil
}

func useFakeTokenStore(t *testing.T) *fakeTokenStore {
	t.Helper()
	f := &fakeTokenStore{entries: map[string]string{}}
	old := tokenBackend
	tokenBackend = func(*cobra.Command, llmcontext.Lookup) tokenStore { return f }
	t.Cleanup(func() { tokenBackend = old })
	return f
}

func activeTokens(t *testing.T, cfgDir string) []token.Token {
	t.Helper()
	toks, err := token.List(token.ListOpts{}, filepath.Join(cfgDir, "gateway-tokens.json"))
	require.NoError(t, err)
	return toks
}

func TestGatewayTokenCreate_QuietPrintsOnlyTheToken(t *testing.T) {
	cbGatewayInit(t)
	out, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "5m", "--quiet")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(out, "\n"), "one line")
	jwt := strings.TrimSpace(out)
	assert.Equal(t, 2, strings.Count(jwt, "."), "a JWT and nothing else: %q", jwt)
	assert.NotContains(t, out, "id:")
}

func TestGatewayTokenCreate_RefusesTTLAboveMaximum(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	_, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "720h", "--quiet")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1s to 1h0m0s")
	assert.Empty(t, activeTokens(t, cfgDir), "nothing is minted")
}

func TestGatewayTokenCreate_OutWritesTheTokenAlone(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	out := filepath.Join(t.TempDir(), "new", "dir", "mint-token")
	stdout, _, err := cbRun(t, "gateway", "token", "create", "devbox-mint", "--ttl", "5m", "--out", out)
	require.NoError(t, err)

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	jwt := strings.TrimSuffix(string(data), "\n")
	assert.Equal(t, 2, strings.Count(jwt, "."))
	assert.NotContains(t, jwt, "\n")
	assert.NotContains(t, stdout, jwt, "the token is not printed when written to a file")
	assert.Contains(t, stdout, "written: "+out)
	assert.Contains(t, stdout, "accessor: ")

	if runtime.GOOS != "windows" {
		st, err := os.Stat(out)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
		dst, err := os.Stat(filepath.Dir(out))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dst.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(out))
	assert.Len(t, entries, 1, "no temporary file is left behind")

	toks := activeTokens(t, cfgDir)
	require.Len(t, toks, 1)
	id, err := token.IDOf(jwt, mustSigningKey(t))
	require.NoError(t, err)
	assert.Equal(t, toks[0].ID, id)
}

func TestGatewayTokenCreate_OutQuietPrintsNothing(t *testing.T) {
	cbGatewayInit(t)
	out := filepath.Join(t.TempDir(), "tok")
	stdout, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "5m", "--out", out, "--quiet")
	require.NoError(t, err)
	assert.Empty(t, stdout)
	assert.FileExists(t, out)
}

func TestGatewayTokenCreate_OutRefusesSymlinkAndRevokes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	cfgDir := cbGatewayInit(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("keep\n"), 0o600))
	link := filepath.Join(dir, "tok")
	require.NoError(t, os.Symlink(target, link))

	_, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "5m", "--out", link)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink")
	assert.Contains(t, err.Error(), "the new token was revoked")
	data, _ := os.ReadFile(target)
	assert.Equal(t, "keep\n", string(data))
	assert.Empty(t, activeTokens(t, cfgDir))
}

func TestGatewayTokenCreate_OutRefusesDirectory(t *testing.T) {
	cbGatewayInit(t)
	_, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "5m", "--out", t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a regular file")
}

func TestGatewayTokenCreate_SaveStoresUnderTheActor(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	store := useFakeTokenStore(t)
	stdout, _, err := cbRun(t, "gateway", "token", "create", "devbox", "--ttl", "5m", "--save")
	require.NoError(t, err)
	assert.Contains(t, stdout, "saved: default/gateway/devbox/token")
	saved := store.entries["default/gateway/devbox/token"]
	require.NotEmpty(t, saved)
	assert.NotContains(t, stdout, saved)
	toks := activeTokens(t, cfgDir)
	require.Len(t, toks, 1)
	assert.Equal(t, "default/gateway/devbox/token", toks[0].SavedTo)
}

func TestGatewayTokenCreate_SaveFailureRevokes(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	store := useFakeTokenStore(t)
	store.setErr = errors.New("vault locked")
	_, _, err := cbRun(t, "gateway", "token", "create", "devbox", "--ttl", "5m", "--save")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vault locked")
	assert.Empty(t, activeTokens(t, cfgDir))
}

func TestGatewayTokenCreate_SaveNeedsAPlainActorName(t *testing.T) {
	cbGatewayInit(t)
	useFakeTokenStore(t)
	_, _, err := cbRun(t, "gateway", "token", "create", "a/b", "--save")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "actor name")
}

func TestGatewayTokenCreate_SaveFileBackend(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	// The backend is cached per process; drop one an earlier test opened.
	dispatch.ClearCached()
	t.Cleanup(dispatch.ClearCached)
	_, _, err := cbRun(t, "gateway", "token", "create", "devbox", "--ttl", "5m", "--save", "--quiet")
	require.NoError(t, err)
	toks := activeTokens(t, cfgDir)
	require.Len(t, toks, 1)
	out, _, err := cbRun(t, "gateway", "token", "revoke", "devbox")
	require.NoError(t, err)
	assert.Contains(t, out, "removed the saved token at default/gateway/devbox/token", "the file backend held the entry")
}

func TestGatewayTokenRevoke_ByFullAccessorAndListedPrefix(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	for range 2 {
		_, _, err := cbRun(t, "gateway", "token", "create", "ci", "--ttl", "5m", "--quiet")
		require.NoError(t, err)
	}
	toks := activeTokens(t, cfgDir)
	require.Len(t, toks, 2)

	out, _, err := cbRun(t, "gateway", "token", "revoke", toks[0].Accessor)
	require.NoError(t, err, "a full accessor is accepted")
	assert.Contains(t, out, "token "+toks[0].ID+" revoked")

	out, _, err = cbRun(t, "gateway", "token", "revoke", toks[1].Accessor[:8]+"...")
	require.NoError(t, err, "the prefix `token list` prints is accepted")
	assert.Contains(t, out, "token "+toks[1].ID+" revoked")
	assert.Empty(t, activeTokens(t, cfgDir))
}

func TestGatewayTokenRevoke_ActorNeedsAllOrKeepNewest(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	store := useFakeTokenStore(t)
	for range 3 {
		_, _, err := cbRun(t, "gateway", "token", "create", "devbox", "--ttl", "5m", "--save")
		require.NoError(t, err)
	}
	_, _, err := cbRun(t, "gateway", "token", "create", "other", "--ttl", "5m", "--quiet")
	require.NoError(t, err)

	_, stderr, err := cbRun(t, "gateway", "token", "revoke", "devbox")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matches 3 tokens")
	assert.Len(t, regexp.MustCompile(`(?m)^\S+\.\.\.\s+devbox\s`).FindAllString(stderr, -1), 3, "the matches are listed")
	assert.Len(t, activeTokens(t, cfgDir), 4, "nothing revoked")

	_, _, err = cbRun(t, "gateway", "token", "revoke", "devbox", "--all", "--keep-newest")
	require.Error(t, err)

	out, _, err := cbRun(t, "gateway", "token", "revoke", "devbox", "--keep-newest")
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(out, "revoked"))
	assert.NotContains(t, out, "removed the saved token", "the newest saved token is kept, so is its entry")
	assert.Contains(t, store.entries, "default/gateway/devbox/token")
	left := activeTokens(t, cfgDir)
	require.Len(t, left, 2)

	out, _, err = cbRun(t, "gateway", "token", "revoke", "devbox")
	require.NoError(t, err, "a single match needs no flag")
	assert.Contains(t, out, "removed the saved token at default/gateway/devbox/token")
	assert.NotContains(t, store.entries, "default/gateway/devbox/token")
	left = activeTokens(t, cfgDir)
	require.Len(t, left, 1)
	assert.Equal(t, "other", left[0].Actor)
}

func TestGatewayTokenRevoke_AllRemovesSavedEntry(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	store := useFakeTokenStore(t)
	for range 2 {
		_, _, err := cbRun(t, "gateway", "token", "create", "devbox", "--ttl", "5m", "--save")
		require.NoError(t, err)
	}
	out, _, err := cbRun(t, "gateway", "token", "revoke", "devbox", "--all")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(out, "removed the saved token"))
	assert.Empty(t, store.entries)
	assert.Empty(t, activeTokens(t, cfgDir))
}

func TestGatewayTokenHelp_HasNoRedirectPlaceholders(t *testing.T) {
	for _, args := range [][]string{
		{"gateway", "token", "--help"},
		{"gateway", "token", "create", "--help"},
		{"gateway", "token", "revoke", "--help"},
		{"gateway", "token", "renew", "--help"},
	} {
		out, _, err := cbRun(t, args...)
		require.NoError(t, err)
		assert.NotRegexp(t, `<[a-z-]+>`, out, "a <placeholder> is a redirect when pasted into bash: %v", args)
	}
}

func mustSigningKey(t *testing.T) []byte {
	t.Helper()
	k, err := LoadGatewaySigningKey(llmcontext.DefaultLookup, false)
	require.NoError(t, err)
	return k
}
