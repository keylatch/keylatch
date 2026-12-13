package cli

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

func tokensOnly(cfg *config.Config) {
	cp := cfg.Connections["github-app"]
	cp.Proxy.GitHub[0].RepositoryTokensOnly = true
	cfg.Connections["github-app"] = cp
}

func (h *sessionProxyHarness) mintLimited(t *testing.T, repos ...string) string {
	return h.mintLimitedWith(t, token.ProxyRepositoryCapability, repos...)
}

// mintLimitedWith makes a repository-limited token with the given capability:
// a VM's carries ProxyRepositoryCapability, a sandbox's MintRepositoryCapability.
func (h *sessionProxyHarness) mintLimitedWith(t *testing.T, capability string, repos ...string) string {
	t.Helper()
	j, _, err := token.Mint(token.TokenSpec{Actor: "vm-devbox", Capabilities: []string{capability}, Repositories: repos,
		TTL: time.Hour, SigningKey: h.key, StorePath: h.store, Approval: "tty+polkit"})
	require.NoError(t, err)
	return j
}

// A VM's token is limited to the VM's repositories in its signed claims; a
// listener takes it only when the token covers every repository the listener
// serves, and takes nothing else.
func TestGitHubProxy_ARepositoryListenerTakesOnlyTokensLimitedToItsRepositories(t *testing.T) {
	h := newSessionProxyHarness(t, nil, true, tokensOnly)
	static := staticTokenFile(t)
	unlimited, _ := h.mint(t, "github.proxy")

	assert.Equal(t, 200, h.get(t, "octo", h.mintLimited(t, "octo/a")), "the VM's own token")
	assert.Equal(t, 200, h.get(t, "octo", h.mintLimited(t, "octo/a", "octo/b")), "a token that covers more")
	assert.Equal(t, 407, h.get(t, "octo", h.mintLimited(t, "octo/other")), "a token for another VM's repository")
	assert.Equal(t, 407, h.get(t, "octo", h.mintLimited(t, "other/a")))
	assert.Equal(t, 407, h.get(t, "octo", unlimited), "a token without a repository limit")
	assert.Equal(t, 407, h.get(t, "octo", static), "the static proxy token, although its file exists")
	assert.Equal(t, 407, h.get(t, "octo", "garbage"))
	assert.Equal(t, 407, h.get(t, "octo", h.mintLimitedWith(t, token.MintRepositoryCapability, "octo/a")), "a sandbox's token is not a VM's")
}

func TestGitHubProxy_AnOrdinaryListenerRefusesALimitedToken(t *testing.T) {
	h := newSessionProxyHarness(t, nil, false)
	assert.Equal(t, 407, h.get(t, "octo", h.mintLimited(t, "octo/a")), "its one capability is not github.proxy")
	assert.Equal(t, 407, h.get(t, "octo", h.mintLimitedWith(t, token.MintRepositoryCapability, "octo/a")))
	good, _ := h.mint(t, "github.proxy")
	assert.Equal(t, 200, h.get(t, "octo", good))
}

func TestCoversRepositories(t *testing.T) {
	assert.True(t, coversRepositories([]string{"Octo/A", "x/y"}, []string{"octo/a"}))
	assert.False(t, coversRepositories(nil, []string{"octo/a"}))
	assert.False(t, coversRepositories([]string{"octo/a"}, nil))
	assert.False(t, coversRepositories([]string{"octo/a"}, []string{"octo/a", "octo/b"}))
}

func TestRepositoryTokensOnlyReachesTheConfigAndTheApprovalText(t *testing.T) {
	cfg := config.Default()
	cfg.Connections = map[string]config.ConnectionPolicy{}
	g := vmGuestForTest("alpha", 47001, "octo/app")
	next, err := applyToConfig(cfg, vmListenerFile(cfg, g))
	require.NoError(t, err)
	p := next.Connections[githubConnection].Proxy.GitHub[0]
	assert.True(t, p.RepositoryTokensOnly)
	assert.Contains(t, managedLines(next), `connections.github-app.proxies[127.0.0.1:47001].repository_tokens_only = true`)
	f := exportApplyFile(next)
	assert.True(t, f.Connections[githubConnection].Proxies[0].RepositoryTokensOnly, "an export keeps it")
}
