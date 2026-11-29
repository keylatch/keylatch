package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// startTestGateway serves the real gateway on a free loopback port with the
// CLI's signing key and token store.
func startTestGateway(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	env := llmcontext.DefaultLookup
	srv, err := gateway.New(gateway.ServerOptions{
		Bind: addr, SigningKey: mustSigningKey(t), TokenStorePath: paths.GatewayTokens(env),
		ApprovalsDir: filepath.Join(t.TempDir(), "approvals"), Env: func(string) string { return "" },
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	return addr
}

func readTokenFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return strings.TrimSpace(string(b))
}

func TestGatewayTokenRenew_RewritesTheFile(t *testing.T) {
	cfgDir := cbGatewayInit(t)
	addr := startTestGateway(t)
	file := filepath.Join(t.TempDir(), "devbox", "mint-token")
	out, _, err := cbRun(t, "gateway", "token", "create", "devbox-mint", "--allow", "github.mint", "--ttl", "1h", "--renewable-for", "48h", "--out", file)
	require.NoError(t, err)
	assert.Contains(t, out, "renew_until: ")
	first := readTokenFile(t, file)

	out, _, err = cbRun(t, "gateway", "token", "renew", "--file", file, "--gateway", addr, "--overlap", "0")
	require.NoError(t, err)
	assert.Contains(t, out, "renewed: "+file)
	second := readTokenFile(t, file)
	assert.NotEqual(t, first, second)
	assert.NotContains(t, out, second, "the token is not printed")

	key := mustSigningKey(t)
	store := filepath.Join(cfgDir, "gateway-tokens.json")
	_, err = token.Verify(first, nil, key, store)
	assert.ErrorIs(t, err, token.ErrTokenRevoked)
	got, err := token.Verify(second, nil, key, store)
	require.NoError(t, err)
	assert.Equal(t, "devbox-mint", got.Actor)
	assert.Equal(t, []string{"github.mint"}, got.Capabilities)

	out, _, err = cbRun(t, "gateway", "token", "renew", "--file", file, "--gateway", "http://"+addr, "--if-expiring-within", "10m")
	require.NoError(t, err)
	assert.Contains(t, out, "not yet due")
	assert.Equal(t, second, readTokenFile(t, file))

	_, _, err = cbRun(t, "gateway", "token", "renew", "--file", file, "--gateway", addr)
	require.NoError(t, err, "the successor renews in turn")
	assert.NotEqual(t, second, readTokenFile(t, file))
	assert.Len(t, activeTokens(t, cfgDir), 2, "the successor and, during its overlap, its predecessor")
}

func TestGatewayTokenRenew_FailureLeavesTheFile(t *testing.T) {
	cbGatewayInit(t)
	addr := startTestGateway(t)
	file := filepath.Join(t.TempDir(), "tok")
	_, _, err := cbRun(t, "gateway", "token", "create", "plain", "--ttl", "10m", "--out", file)
	require.NoError(t, err)
	before := readTokenFile(t, file)

	_, _, err = cbRun(t, "gateway", "token", "renew", "--file", file, "--gateway", addr)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not_renewable")
	assert.Equal(t, before, readTokenFile(t, file))
	entries, _ := os.ReadDir(filepath.Dir(file))
	assert.Len(t, entries, 1, "the temporary file is removed")

	_, _, err = cbRun(t, "gateway", "token", "renew", "--file", file, "--gateway", "https://"+addr)
	require.Error(t, err, "only http is spoken")
	_, _, err = cbRun(t, "gateway", "token", "renew", "--file", filepath.Join(t.TempDir(), "missing"), "--gateway", addr)
	require.Error(t, err)
}

func TestGatewayTokenCreate_RenewableForRefusals(t *testing.T) {
	cbGatewayInit(t)
	for _, args := range [][]string{
		{"--renewable-for", "9000h"}, {"--renewable-for", "soon"}, {"--renewable-for", "24h", "--max-uses", "3"},
	} {
		_, _, err := cbRun(t, append([]string{"gateway", "token", "create", "x", "--ttl", "10m"}, args...)...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "--renewable-for", args)
	}
}
