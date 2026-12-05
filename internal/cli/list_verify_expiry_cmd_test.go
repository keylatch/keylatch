package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func caStoreConnection(t *testing.T, f *caFixture, metaPath string, conn connections.Connection) {
	t.Helper()
	data, err := json.Marshal(conn)
	require.NoError(t, err)
	require.NoError(t, newDispatchedStore(f.cfg, f.env).Set(context.Background(), metaPath, data, backend.Meta{}))
}

func caListFixture(t *testing.T) (*caFixture, string) {
	t.Helper()
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	secret := caSecret("list")
	tested := time.Now().Add(-2 * time.Hour)
	caStoreConnection(t, f, "default/ai/openrouter/meta", connections.Connection{
		Provider: "openrouter", Account: "default", Namespace: "default", Status: "connected",
		Fields: []string{"api_key"}, LastTested: &tested,
	})
	caStoreConnection(t, f, "default/custom/inhouse/meta", connections.Connection{
		Provider: "inhouse", Account: "default", Namespace: "default", Status: "untested",
	})
	require.NoError(t, newDispatchedStore(f.cfg, f.env).Set(context.Background(),
		"default/ai/openrouter/api_key", []byte(secret), backend.Meta{}))
	return f, secret
}

func TestListCmdTableShowsConnectionsWithoutValues(t *testing.T) {
	_, secret := caListFixture(t)

	out, errOut, err := caRun(t, nil, "connection", "list")
	require.NoError(t, err)
	assert.NotContains(t, errOut, "audit logger unavailable")
	assert.NotContains(t, out, secret)
	assert.Contains(t, out, "PROVIDER")
	assert.Contains(t, out, "USABLE")
	assert.Regexp(t, `openrouter\s+default\s+connected\s+\S.*\s+never\s+yes`, out)
	assert.Regexp(t, `inhouse\s+default\s+untested\s+.*no \(unknown-provider\)`, out)
	assert.Contains(t, out, "2 connections (file backend)")
}

func TestListCmdJSONInLLMSession(t *testing.T) {
	_, secret := caListFixture(t)
	caSetLLMSession(t)

	out, _, err := caRun(t, nil, "connection", "list", "--json")
	require.NoError(t, err)
	assert.NotContains(t, out, secret)
	var rows []map[string]string
	require.NoError(t, json.Unmarshal([]byte(out), &rows))
	require.Len(t, rows, 2)
	byProvider := map[string]map[string]string{}
	for _, r := range rows {
		byProvider[r["provider"]] = r
	}
	assert.Equal(t, "yes", byProvider["openrouter"]["usable"], "gateway modes stay usable in LLM sessions")
	assert.Equal(t, "connected", byProvider["openrouter"]["status"])
	assert.Equal(t, "no", byProvider["inhouse"]["usable"])
	assert.Equal(t, "unknown-provider", byProvider["inhouse"]["reason"])
}

func caFakeCosign(t *testing.T, exitCode int) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake cosign is a shell script")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\necho fake-cosign-output\nexit " + string(rune('0'+exitCode)) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cosign"), []byte(script), 0o700))
	t.Setenv("PATH", dir)
	return argsFile
}
