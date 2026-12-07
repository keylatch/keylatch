package cli

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func envWithConfigDir(dir, listen string) func(string) string {
	return func(k string) string {
		switch k {
		case "KEYLATCH_CONFIG_DIR":
			return dir
		case "KEYLATCH_GATEWAY_LISTEN":
			return listen
		}
		return ""
	}
}

func writeHealthState(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{}`), 0o600))
	krDir := filepath.Join(dir, "keyring")
	require.NoError(t, os.MkdirAll(krDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(krDir, "keyring.json"), []byte(`{}`), 0o600))
}

func TestCheckHealth_Gateway(t *testing.T) {
	t.Parallel()
	serve := func(status int) (addr string, hits *atomic.Int32) {
		hits = new(atomic.Int32)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Header.Get("Authorization") != "" || r.URL.Path != "/health" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(status)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://"), hits
	}
	closed := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		require.NoError(t, l.Close())
		return addr
	}
	okAddr, okHits := serve(http.StatusOK)
	badAddr, _ := serve(http.StatusInternalServerError)
	closedAddr := closed()
	t.Cleanup(func() { assert.Positive(t, okHits.Load(), "the probe reaches /health") })

	tests := []struct {
		name      string
		bootstrap bool
		listen    string
		healthy   bool
		want      string
	}{
		{"not bootstrapped", false, okAddr, false, "config: not present (not set up)"},
		{"configured but not listening", true, closedAddr, false, "gateway: not answering at " + closedAddr},
		{"listening and healthy", true, okAddr, true, "gateway: serving"},
		{"answers non-2xx", true, badAddr, false, "gateway: answered 500 at " + badAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tt.bootstrap {
				writeHealthState(t, dir)
			}
			res := checkHealth(envWithConfigDir(dir, tt.listen), false, nil, httpGatewayProbe)
			assert.Equal(t, tt.healthy, res.Healthy)
			assert.Contains(t, res.Lines, tt.want)
			if tt.healthy {
				assert.Equal(t, "healthy", res.Lines[len(res.Lines)-1])
			} else {
				assert.Equal(t, "unhealthy", res.Lines[len(res.Lines)-1])
			}
		})
	}
}

func TestGatewayHealthURL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHealthState(t, dir)
	cfg := filepath.Join(dir, "config.json")
	for listen, want := range map[string]string{
		"":                "http://127.0.0.1:7878/health",
		"172.30.0.2:7878": "http://172.30.0.2:7878/health",
	} {
		got, err := gatewayHealthURL(envWithConfigDir(dir, listen), cfg)
		require.NoError(t, err, listen)
		assert.Equal(t, want, got, listen)
	}
	for _, bad := range []string{"0.0.0.0:9000", "[::]:9000", "gateway.local:9000", "172.30.0.2", "172.30.0.2:0"} {
		_, err := gatewayHealthURL(envWithConfigDir(dir, bad), cfg)
		assert.Error(t, err, bad)
	}
}

func TestCheckHealth_ConfigThatDoesNotLoadIsUnhealthy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHealthState(t, dir)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{not json`), 0o600))
	probed := false
	res := checkHealth(envWithConfigDir(dir, ""), false, nil, func(string) (int, error) { probed = true; return 200, nil })
	assert.False(t, res.Healthy)
	assert.Contains(t, res.Lines, "config: unreadable or invalid")
	assert.False(t, probed, "the default address must not be probed when the config does not load")
}

func TestCheckHealth_InvalidListenIsUnhealthy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHealthState(t, dir)
	probed := false
	res := checkHealth(envWithConfigDir(dir, "0.0.0.0:7878"), false, nil, func(string) (int, error) { probed = true; return 200, nil })
	assert.False(t, res.Healthy)
	assert.Contains(t, strings.Join(res.Lines, "\n"), "gateway: the listen address is not valid")
	assert.False(t, probed)
}

func TestCheckHealth_UnreadableConfig_Unhealthy(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("directory mode 0o000 does not deny owner access on Windows; a permission-denied stat cannot be reliably simulated")
	}
	if os.Getuid() == 0 {
		t.Skip("running as root — permission bits are not enforced")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "config.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{}`), 0o600))
	// Deny traversal into the parent dir so os.Stat(cfgPath) fails with a
	// permission error rather than os.IsNotExist.
	require.NoError(t, os.Chmod(filepath.Dir(cfgPath), 0o000))
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(cfgPath), 0o700) })

	env := func(k string) string {
		if k == "KEYLATCH_CONFIG" {
			return cfgPath
		}
		return ""
	}
	res := checkHealth(env, false, nil, nil)
	assert.False(t, res.Healthy)
	assert.Contains(t, res.Lines, "unhealthy")
}

func TestCheckHealth_ProbeServer_NeverFailsHealthOnItsOwn(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeHealthState(t, dir)
	up := func(string) (int, error) { return http.StatusOK, nil }
	res := checkHealth(envWithConfigDir(dir, ""), true, func() bool { return false }, up)
	assert.True(t, res.Healthy, "an unreachable local server must not fail the healthcheck")
	assert.Contains(t, res.Lines, "server: not reachable (informational)")

	res = checkHealth(envWithConfigDir(dir, ""), true, func() bool { return true }, up)
	assert.True(t, res.Healthy)
	assert.Contains(t, res.Lines, "server: reachable")
}

func TestNewHealthCmd_NameIsExactlyHealth(t *testing.T) {
	t.Parallel()
	cmd := newHealthCmd()
	assert.Equal(t, "health", cmd.Use[:len("health")])
	assert.Equal(t, "health", cmd.Name())
}
