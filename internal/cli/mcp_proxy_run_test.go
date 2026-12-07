package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/connections"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
)

// The token is built by concatenation so scanners do not flag the fixture.
const mcpTestToken = "mcp" + "-remote-token-0123456789abcdef"

type mcpRemote struct {
	mu   sync.Mutex
	auth []string
}

func (r *mcpRemote) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auth...)
}

// mcpFixture stores a custom connection bound to a loopback MCP server that
// answers every request, and returns the server and its endpoint URL.
func mcpFixture(t *testing.T, echoToken bool) (*mcpRemote, string) {
	t.Helper()
	f := caNewVault(t, envelope.XChaCha20Poly1305)
	rm := &mcpRemote{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rm.mu.Lock()
		rm.auth = append(rm.auth, r.Header.Get("Authorization"))
		rm.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		result := `"pong"`
		if echoToken {
			result = `"` + mcpTestToken + `"`
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	_, err = connections.SaveCustom(context.Background(), "mcp-demo", connections.CustomOptions{
		Fields: map[string][]byte{"token": []byte(mcpTestToken)},
		Binding: registry.CustomBinding{
			Hosts: []string{u.Host},
			Slots: []registry.Slot{{Field: "token", In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{u.Host}}},
			Shape: registry.PlaceholderShape{MinLength: registry.DefaultCustomMinLength},
			Env:   map[string]string{"token": "MCP_DEMO_TOKEN"},
		},
		Caller: connections.CallerHuman,
	}, newDispatchedStore(f.cfg, os.Getenv))
	require.NoError(t, err)
	return rm, srv.URL + "/mcp"
}

// mcpPolicy installs the policy mcp-demo is decided against: any non-service
// caller may use it through the gateway runtime, or, when allow is false,
// nothing is allowed.
func mcpPolicy(t *testing.T, allow bool) {
	t.Helper()
	dir := t.TempDir()
	e := &enforce.Enforcer{
		PolicyPath: filepath.Join(dir, "policy.json"),
		PolicyDir:  filepath.Join(dir, "policy.d"),
		GrantPath:  filepath.Join(dir, "grants.json"),
	}
	if allow {
		doc, err := connpolicy.Parse([]byte(`{"schema_version": 2, "connection": "mcp-demo", "max_ttl": "10m",
  "callers": {"agent": {"allow": true, "runtimes": ["gateway"]}, "host": {"allow": true, "runtimes": ["gateway"]}, "human": {"allow": true, "runtimes": ["gateway"]}}}`))
		require.NoError(t, err)
		require.NoError(t, (connpolicy.Store{Dir: e.PolicyDir}).Replace(map[string]connpolicy.Document{"mcp-demo": doc}))
	}
	t.Cleanup(enforce.SetDefault(e))
}

func runMCPProxyCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	res := cdExec(t, NewRootCommand(), strings.NewReader(stdin), append([]string{"mcp", "proxy"}, args...)...)
	return res.out, res.e
}

func TestMCPProxy_ForwardsWithTheTokenTheClientNeverHolds(t *testing.T) {
	rm, remoteURL := mcpFixture(t, true)
	mcpPolicy(t, true)

	out, err := runMCPProxyCLI(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n", "mcp-demo", "--url", remoteURL)
	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer " + mcpTestToken}, rm.seen(), "the remote got the stored token")
	assert.Contains(t, out, `"jsonrpc"`)
	assert.NotContains(t, out, mcpTestToken, "an answer that repeats the token is redacted")
}

func TestMCPProxy_PolicyDenialStopsBeforeAnyRequest(t *testing.T) {
	rm, remoteURL := mcpFixture(t, false)
	mcpPolicy(t, false)

	out, err := runMCPProxyCLI(t, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n", "mcp-demo", "--url", remoteURL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mcp proxy:")
	assert.Equal(t, exitcode.PolicyDeny, caExitCode(err))
	assert.Empty(t, out)
	assert.Empty(t, rm.seen(), "nothing reached the remote server")
}

func TestMCPProxy_RefusesWhatItCannotBind(t *testing.T) {
	_, remoteURL := mcpFixture(t, false)
	mcpPolicy(t, true)

	_, err := runMCPProxyCLI(t, "", "no-such-connection", "--url", remoteURL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "declares no host bindings")

	_, err = runMCPProxyCLI(t, "", "mcp-demo", "--url", "https://elsewhere.example/mcp")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "outside the hosts")
	assert.Equal(t, exitcode.UserError, caExitCode(err))

	_, err = runMCPProxyCLI(t, "", "mcp-demo", "--url", "http://203.0.113.9:80/mcp")
	require.Error(t, err, "the credential is not sent in the clear")

	_, err = runMCPProxyCLI(t, "", "mcp-demo", "--url", remoteURL, "--oauth-scope", "read")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "need --oauth")
}

func TestDenialReason(t *testing.T) {
	assert.Equal(t, "because", denialReason(enforce.Decision{Reason: "because", ApprovalRequired: true}))
	assert.Contains(t, denialReason(enforce.Decision{ApprovalRequired: true}), "needs an approval this command cannot collect")
	assert.Contains(t, denialReason(enforce.Decision{Source: "rules"}), "(source rules)")
}
