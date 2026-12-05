//go:build live

package live

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/registry/liveproven"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// proofs names the modes the tests below run for each template. It must equal
// release-checks/live-proven.json, so a template cannot be listed as
// live-proven without a test, or tested without being listed.
var proofs = map[string][]string{
	"openai":     {"gateway", "placeholder"},
	"anthropic":  {"gateway", "placeholder"},
	"openrouter": {"gateway"},
	"github":     {"gateway", "placeholder", "adapter"},
	"github-app": {"placeholder"},
	"stripe":     {"gateway"},
}

func TestProofsMatchLiveProvenList(t *testing.T) {
	require.ElementsMatch(t, liveproven.IDs(), keys(proofs))
	for id, modes := range proofs {
		want := liveproven.Modes(id)
		sort.Strings(want)
		got := append([]string(nil), modes...)
		sort.Strings(got)
		assert.Equalf(t, want, got, "modes of %s", id)
	}
}

func keys(m map[string][]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// gatewayClient is the program a gateway run starts. Like an SDK it reaches the
// provider through a base URL variable and sends the session token as its key.
const gatewayClient = `
const [method, baseVar, path, header, body] = process.argv.slice(2);
const base = process.env[baseVar];
const token = process.env.KEYLATCH_GATEWAY_TOKEN;
if (!base || !token) { console.error("the gateway settings are missing"); process.exit(2); }
const headers = { "content-type": "application/json", "anthropic-version": "2023-06-01" };
headers[header] = header.toLowerCase() === "authorization" ? "Bearer " + token : token;
const res = await fetch(base + path, { method, headers, body: body || undefined });
console.log("status=" + res.status);
console.log((await res.text()).slice(0, 2000));
process.exit(res.status === 200 ? 0 : 1);
`

// placeholderClient is the program a placeholder run starts. It sends the
// placeholder it finds in the key variable to the real provider host through
// the proxy and the CA bundle the run sets up.
const placeholderClient = `
import os, sys, urllib.request
url, header, var = sys.argv[1:4]
value = os.environ[var]
req = urllib.request.Request(url, headers={"user-agent": "keylatch-live", "anthropic-version": "2023-06-01"})
req.add_header(header, "Bearer " + value if header.lower() == "authorization" else value)
with urllib.request.urlopen(req, timeout=30) as res:
    print("status=%d" % res.status)
    print(res.read(2000).decode("utf-8", "replace"))
`

// gatewayCall stores the credential, starts the gateway and runs the node
// client through the gateway runtime.
func gatewayCall(t *testing.T, provider, field, secret, method, baseVar, path, header, body, marker string) {
	t.Helper()
	r := newRig(t, nil)
	r.connect(provider, field, secret)
	r.startGateway()
	client := r.writeFile("gateway-client.mjs", gatewayClient)
	out := r.run(provider, "gateway", nil, "node", client, method, baseVar, path, header, body)
	assert.Contains(t, out, "status=200")
	assert.Contains(t, out, marker)
	assert.NotContains(t, out, secret)
}

// placeholderCall stores the credential, starts keylatchd and runs the python
// client through the placeholder runtime.
func placeholderCall(t *testing.T, provider, field, secret, url, header, keyVar, marker string) {
	t.Helper()
	r := newRig(t, nil)
	r.connect(provider, field, secret)
	r.startDaemon()
	client := r.writeFile("placeholder-client.py", placeholderClient)
	out := r.run(provider, "placeholder", nil, "python3", client, url, header, keyVar)
	assert.Contains(t, out, "status=200")
	assert.Contains(t, out, marker)
	assert.NotContains(t, out, secret)
}

func TestOpenAIGateway(t *testing.T) {
	v := need(t, "LIVE_OPENAI_API_KEY")
	gatewayCall(t, "openai", "api_key", v["LIVE_OPENAI_API_KEY"], "GET", "OPENAI_BASE_URL", "/models", "authorization", "", `"data"`)
}

func TestOpenAIPlaceholder(t *testing.T) {
	v := need(t, "LIVE_OPENAI_API_KEY")
	placeholderCall(t, "openai", "api_key", v["LIVE_OPENAI_API_KEY"], "https://api.openai.com/v1/models", "authorization", "OPENAI_API_KEY", `"data"`)
}

func TestOpenRouterGateway(t *testing.T) {
	v := need(t, "LIVE_OPENROUTER_API_KEY")
	gatewayCall(t, "openrouter", "api_key", v["LIVE_OPENROUTER_API_KEY"], "GET", "OPENROUTER_BASE_URL", "/models", "authorization", "", `"data"`)
}

// anthropicModel is the cheapest model by default; LIVE_ANTHROPIC_MODEL
// replaces it.
func anthropicModel() string {
	return envOr("LIVE_ANTHROPIC_MODEL", "claude-haiku-4-5")
}

func TestAnthropicGateway(t *testing.T) {
	v := need(t, "LIVE_ANTHROPIC_API_KEY")
	body := `{"model":"` + anthropicModel() + `","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`
	gatewayCall(t, "anthropic", "api_key", v["LIVE_ANTHROPIC_API_KEY"], "POST", "ANTHROPIC_BASE_URL", "/v1/messages", "x-api-key", body, `"content"`)
}

func TestAnthropicPlaceholder(t *testing.T) {
	v := need(t, "LIVE_ANTHROPIC_API_KEY")
	placeholderCall(t, "anthropic", "api_key", v["LIVE_ANTHROPIC_API_KEY"], "https://api.anthropic.com/v1/models", "x-api-key", "ANTHROPIC_API_KEY", `"data"`)
}

// testKeyPrefixes are the prefixes of a Stripe test-mode secret key and a
// test-mode restricted key. The suite refuses any other key, so it can never
// move money.
var testKeyPrefixes = []string{"sk_" + "test" + "_", "rk_" + "test" + "_"}

func isStripeTestKey(key string) bool {
	for _, p := range testKeyPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func TestStripeGateway(t *testing.T) {
	v := need(t, "LIVE_STRIPE_TEST_KEY")
	key := v["LIVE_STRIPE_TEST_KEY"]
	if !isStripeTestKey(key) {
		t.Fatal("LIVE_STRIPE_TEST_KEY is not a test-mode key; the live suite only runs against Stripe test mode")
	}
	gatewayCall(t, "stripe", "secret_key", key, "GET", "KEYLATCH_GATEWAY_URL", "/api/stripe/balance", "authorization", "", `"balance"`)
}

func TestGitHubGateway(t *testing.T) {
	v := need(t, "LIVE_GITHUB_TOKEN")
	gatewayCall(t, "github", "token", v["LIVE_GITHUB_TOKEN"], "GET", "KEYLATCH_GATEWAY_URL", "/api/github/user", "authorization", "", `"login"`)
}

// TestGitHubPlaceholderGh runs the gh CLI, which finds only a placeholder in
// GH_TOKEN, through the placeholder runtime.
func TestGitHubPlaceholderGh(t *testing.T) {
	v := need(t, "LIVE_GITHUB_TOKEN")
	r := newRig(t, nil)
	r.connect("github", "token", v["LIVE_GITHUB_TOKEN"])
	r.startDaemon()
	out := strings.TrimSpace(r.run("github", "placeholder", nil, "gh", "api", "user", "--jq", ".login"))
	assert.NotEmpty(t, out, "gh api user printed no login")
	assert.NotContains(t, out, v["LIVE_GITHUB_TOKEN"])
}

var headLine = regexp.MustCompile(`(?m)^[0-9a-f]{40}\s+HEAD$`)

// TestGitHubPlaceholderGit runs git over HTTPS through the placeholder
// runtime; the daemon's proxy supplies the password toward github.com.
func TestGitHubPlaceholderGit(t *testing.T) {
	v := need(t, "LIVE_GITHUB_TOKEN")
	r := newRig(t, nil)
	r.connect("github", "token", v["LIVE_GITHUB_TOKEN"])
	r.startDaemon()
	out := r.run("github", "placeholder", nil, "git", "ls-remote", repoURL(), "HEAD")
	assert.Regexp(t, headLine, out)
}

// TestGitHubAdapter proves the git_credential adapter: inside a daemon session
// `keylatch git-credential` answers git with a placeholder for github.com and
// with nothing for another host, and git authenticates with that answer alone.
func TestGitHubAdapter(t *testing.T) {
	v := need(t, "LIVE_GITHUB_TOKEN")
	r := newRig(t, nil)
	r.connect("github", "token", v["LIVE_GITHUB_TOKEN"])
	r.startDaemon()

	ask := func(host string) string {
		return r.run("github", "placeholder", nil, "sh", "-c",
			"printf 'protocol=https\\nhost="+host+"\\n\\n' | keylatch git-credential get")
	}
	answer := ask("github.com")
	assert.Contains(t, answer, "password=")
	assert.NotContains(t, answer, v["LIVE_GITHUB_TOKEN"])
	assert.NotContains(t, ask("example.com"), "password=")

	out := r.run("github", "placeholder", nil, "git",
		"-c", "credential.helper=", "-c", "credential.helper=!keylatch git-credential",
		"ls-remote", repoURL(), "HEAD")
	assert.Regexp(t, headLine, out)
}

// repoURL is the repository git reads. LIVE_GITHUB_REPO (owner/name) names one
// the token can read. Use a private repository: git sends credentials only
// when the server asks for them, so a public one proves nothing about the
// credential. The default is this project's own repository.
func repoURL() string {
	return "https://github.com/" + envOr("LIVE_GITHUB_REPO", "keylatch/keylatch")
}

// TestGitHubAppMinted runs gh against a GitHub App connection. The daemon mints
// an installation token from the App's private key when gh's first request
// needs it, the proxy substitutes it for the placeholder gh holds, and the
// token reaches only the one repository the mint policy allows.
func TestGitHubAppMinted(t *testing.T) {
	v := need(t, "LIVE_GITHUB_APP_ID", "LIVE_GITHUB_APP_PRIVATE_KEY", "LIVE_GITHUB_APP_INSTALLATION_ID", "LIVE_GITHUB_APP_REPO")
	repo := v["LIVE_GITHUB_APP_REPO"]
	owner, _, ok := strings.Cut(repo, "/")
	require.True(t, ok, "LIVE_GITHUB_APP_REPO must be owner/name")

	r := newRig(t, func(c *config.Config) {
		// A minted run hands the command a usable token, which the operator
		// must allow in the config.
		c.AllowUnverifiedSession = true
		c.Connections = map[string]config.ConnectionPolicy{
			"github-app": {Mint: &config.MintPolicy{GitHubApp: &config.GitHubAppMintPolicy{
				Callers:            []string{"human", "service", "host"},
				PlaceholderCallers: []string{"human", "service", "host"},
				AllowRepos:         []string{repo},
				PermissionCeiling:  map[string]string{"contents": "read"},
				MaxTTL:             600,
			}}},
		}
	})
	r.connect("github-app", "private_key", v["LIVE_GITHUB_APP_PRIVATE_KEY"],
		"-f", "app_id="+v["LIVE_GITHUB_APP_ID"],
		"-f", "installation_"+strings.ToLower(owner)+"="+v["LIVE_GITHUB_APP_INSTALLATION_ID"])

	r.startDaemon()
	out := r.run("github-app", "", nil,
		"gh", "api", "installation/repositories", "--jq", ".repositories[].full_name")
	assert.Equal(t, strings.ToLower(repo), strings.ToLower(strings.TrimSpace(out)))
}
