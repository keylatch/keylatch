package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthCmd_ReflectsTheGateway(t *testing.T) {
	cfgDir := cbIsolate(t)
	var exits []int
	prev := healthExit
	healthExit = func(code int) { exits = append(exits, code) }
	t.Cleanup(func() { healthExit = prev })

	out, _, err := cbRun(t, "health")
	require.NoError(t, err)
	assert.Contains(t, out, "config: not present (not set up)\nkeyring: not present (not set up)\n")
	assert.True(t, strings.HasSuffix(out, "\nunhealthy\n"))
	assert.Equal(t, []int{1}, exits, "a container that is not set up is unhealthy")

	_, _, err = cbRun(t, "setup", "--headless", "--backend", "file")
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(srv.Close)
	t.Setenv("KEYLATCH_GATEWAY_LISTEN", strings.TrimPrefix(srv.URL, "http://"))

	exits = nil
	out, _, err = cbRun(t, "health", "--probe-server")
	require.NoError(t, err)
	assert.Contains(t, out, "config: ok\nkeyring: ok\ngateway: serving\n")
	assert.Contains(t, out, "server: ")
	assert.True(t, strings.HasSuffix(out, "\nhealthy\n"))
	assert.Empty(t, exits)

	krBytes, err := os.ReadFile(filepath.Join(cfgDir, "keyring", "keyring.json"))
	require.NoError(t, err)
	assert.NotContains(t, out, string(krBytes))

	srv.Close()
	out, _, err = cbRun(t, "health")
	require.NoError(t, err)
	assert.Contains(t, out, "gateway: not answering at ")
	assert.Equal(t, []int{1}, exits)
}

func TestResolveOperatingModeForDoctor(t *testing.T) {
	cbIsolate(t)
	assert.Equal(t, "standard", resolveOperatingModeForDoctor())

	t.Setenv("KEYLATCH_MODE", "canary")
	assert.Equal(t, "canary", resolveOperatingModeForDoctor())

	t.Setenv("KEYLATCH_MODE", "bogus")
	assert.Equal(t, "unknown", resolveOperatingModeForDoctor())
}
