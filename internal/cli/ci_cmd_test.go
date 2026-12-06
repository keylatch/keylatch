package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/ci"
	"github.com/keylatch/keylatch/internal/ci/citest"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/testutil"
)

const ciTestAudience = "keylatch-ci"

type ciJob struct {
	issuer  *citest.Issuer
	env     map[string]string
	envFile string
	token   string
}

// setupCIJob stands up a fake Actions runner that hands out token and a config
// that trusts acme/app on main for the github-app connection.
func setupCIJob(t *testing.T, claims jwt.MapClaims) *ciJob {
	t.Helper()
	testutil.ClearLLMSessionEnv(t)
	testutil.SetupHermeticConfig(t)
	job := &ciJob{issuer: citest.NewIssuer(t), env: map[string]string{}}
	job.token = job.issuer.Sign(t, claims)

	runner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer runner-secret" || r.URL.Query().Get("audience") != ciTestAudience {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": job.token})
	}))
	t.Cleanup(runner.Close)

	dir := t.TempDir()
	job.envFile = filepath.Join(dir, "github_env")
	job.env = map[string]string{
		"ACTIONS_ID_TOKEN_REQUEST_URL": runner.URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret",
		"GITHUB_ENV": job.envFile, "RUNNER_TEMP": dir,
	}
	cfg := config.Default()
	cfg.CI = &config.CIConfig{Trust: []config.CITrust{{
		Provider: ci.GitHubActions, Audience: ciTestAudience, JWKSURL: job.issuer.JWKSURL,
		Repositories: []string{"acme/app"}, Refs: []string{"refs/heads/main"}, Connections: []string{"github-app"},
	}}}
	cfgPath := filepath.Join(dir, "config.json")
	require.NoError(t, config.Save(cfgPath, cfg))
	t.Setenv("KEYLATCH_CONFIG", cfgPath)

	prevV, prevEnv := ciVerifier, ciGetenv
	t.Cleanup(func() { ciVerifier, ciGetenv = prevV, prevEnv })
	ciVerifier = &ci.Verifier{AllowHTTP: true}
	ciGetenv = func(k string) string { return job.env[k] }
	return job
}

func runCI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	root := NewRootCommand()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	full := append([]string{"setup", "ci"}, args...)
	root.SetArgs(full)
	err := root.ExecuteContext(context.Background())
	code = ReportError(root, full, err, &errOut)
	return out.String(), errOut.String(), code
}

func TestCIScopedEnforce(t *testing.T) {
	allow := func(context.Context, enforce.Request) enforce.Decision { return enforce.Decision{Allow: true} }
	env := map[string]string{}
	prev := ciGetenv
	t.Cleanup(func() { ciGetenv = prev })
	ciGetenv = func(k string) string { return env[k] }
	scoped := ciScopedEnforce(allow)
	ctx := context.Background()

	assert.True(t, scoped(ctx, enforce.Request{Connection: "anything"}).Allow, "no session leaves policy alone")

	dir := t.TempDir()
	good, err := ci.WriteSession(dir, ci.Session{Connections: []string{"github-app"}, Expires: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	env[ci.SessionEnv] = good
	assert.True(t, scoped(ctx, enforce.Request{Connection: "github-app"}).Allow)
	d := scoped(ctx, enforce.Request{Connection: "stripe"})
	assert.False(t, d.Allow)
	assert.Equal(t, "ci-session", d.Source)

	expired, err := ci.WriteSession(filepath.Join(dir, "old"), ci.Session{Connections: []string{"github-app"}, Expires: time.Now().Add(-time.Minute)})
	require.NoError(t, err)
	env[ci.SessionEnv] = expired
	assert.False(t, scoped(ctx, enforce.Request{Connection: "github-app"}).Allow, "an expired session denies")

	env[ci.SessionEnv] = filepath.Join(dir, "missing")
	d = scoped(ctx, enforce.Request{Connection: "github-app"})
	assert.False(t, d.Allow, "an unreadable session denies")
	assert.Contains(t, d.Reason, "cannot be used")
}

func TestSetupCIExchangeScopesTheJob(t *testing.T) {
	job := setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	stdout, stderr, code := runCI(t, "--provider", "github-actions")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "connections: github-app")
	assert.Contains(t, stderr, `"outcome":"ok"`)
	assert.Contains(t, stderr, `"repository":"acme/app"`)
	assert.NotContains(t, stdout+stderr, job.token, "the token is never printed")
	env, err := os.ReadFile(job.envFile)
	require.NoError(t, err)
	assert.Contains(t, string(env), ci.SessionEnv+"=")
}

func TestSetupCIExchangeDeniesWhatNoTrustEntryAccepts(t *testing.T) {
	cases := []struct {
		name, reason string
		claims       jwt.MapClaims
	}{
		{"wrong repository", "repository_not_trusted", citest.GitHubClaims(ciTestAudience, "acme/other", "refs/heads/main")},
		{"wrong ref", "ref_not_trusted", citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/feature")},
		{"wrong audience", "token_invalid", citest.GitHubClaims("elsewhere", "acme/app", "refs/heads/main")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			job := setupCIJob(t, tc.claims)
			_, stderr, code := runCI(t, "--provider", "github-actions")
			assert.NotEqual(t, 0, code)
			assert.Contains(t, stderr, `"outcome":"denied"`)
			assert.Contains(t, stderr, tc.reason)
			_, err := os.Stat(job.envFile)
			assert.True(t, os.IsNotExist(err), "a denied exchange exports nothing")
		})
	}
}

func TestSetupCIExchangeDeniesWithoutAnIDToken(t *testing.T) {
	job := setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	delete(job.env, "ACTIONS_ID_TOKEN_REQUEST_URL")
	_, stderr, code := runCI(t, "--provider", "github-actions")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "no_token")
	assert.Contains(t, stderr, "id-token: write")
}

func TestSetupCIExchangeFailsClosedWhenKeysAreUnavailable(t *testing.T) {
	job := setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	cfg, err := config.Load(os.Getenv("KEYLATCH_CONFIG"))
	require.NoError(t, err)
	cfg.CI.Trust[0].JWKSURL = "http://127.0.0.1:1/jwks"
	require.NoError(t, config.Save(os.Getenv("KEYLATCH_CONFIG"), cfg))
	_, stderr, code := runCI(t, "--provider", "github-actions")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "keys_unavailable")
	_, statErr := os.Stat(job.envFile)
	assert.True(t, os.IsNotExist(statErr))
}

func TestSetupCIExchangeGitLabReadsTheTokenVariable(t *testing.T) {
	job := setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	cfg, err := config.Load(os.Getenv("KEYLATCH_CONFIG"))
	require.NoError(t, err)
	cfg.CI.Trust = []config.CITrust{{
		Provider: ci.GitLab, Audience: ciTestAudience, JWKSURL: job.issuer.JWKSURL, Issuer: "https://gitlab.example.com",
		Repositories: []string{"grp/app"}, Refs: []string{"refs/heads/main"}, Connections: []string{"deploy"},
	}}
	require.NoError(t, config.Save(os.Getenv("KEYLATCH_CONFIG"), cfg))

	_, stderr, code := runCI(t, "--provider", "gitlab", "--env-file", job.envFile)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "no_token")
	assert.Contains(t, stderr, gitlabTokenEnv+" is empty")

	job.env[gitlabTokenEnv] = job.issuer.Sign(t, jwt.MapClaims{
		"iss": "https://gitlab.example.com", "aud": ciTestAudience, "exp": time.Now().Add(time.Hour).Unix(),
		"project_path": "grp/app", "ref": "main", "ref_type": "branch",
	})
	stdout, stderr, code := runCI(t, "--provider", "gitlab", "--env-file", job.envFile)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "connections: deploy")
	env, err := os.ReadFile(job.envFile)
	require.NoError(t, err)
	assert.Contains(t, string(env), ci.SessionEnv+"=")
}

func TestSetupCIExchangeNeedsATrustEntryAndOneAudience(t *testing.T) {
	setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	cfgPath := os.Getenv("KEYLATCH_CONFIG")
	cfg, err := config.Load(cfgPath)
	require.NoError(t, err)

	cfg.CI.Trust = nil
	require.NoError(t, config.Save(cfgPath, cfg))
	_, stderr, code := runCI(t, "--provider", "github-actions")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "no ci.trust entry for github-actions")

	cfg.CI.Trust = []config.CITrust{
		{Provider: ci.GitHubActions, Audience: "a", Connections: []string{"c"}},
		{Provider: ci.GitHubActions, Audience: "b", Connections: []string{"c"}},
	}
	require.NoError(t, config.Save(cfgPath, cfg))
	_, stderr, code = runCI(t, "--provider", "github-actions")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "name one with --audience")
}

func TestSetupCIExchangeRejectsAnUnknownProvider(t *testing.T) {
	setupCIJob(t, citest.GitHubClaims(ciTestAudience, "acme/app", "refs/heads/main"))
	_, stderr, code := runCI(t, "--provider", "circleci")
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, "--provider must be github-actions or gitlab")
}

func TestCIReasonNamesTheRefusal(t *testing.T) {
	for want, err := range map[string]error{
		"repository_not_trusted":  ci.ErrRepository,
		"ref_not_trusted":         ci.ErrRef,
		"environment_not_trusted": ci.ErrEnvironment,
		"workflow_not_trusted":    ci.ErrWorkflow,
		"trust_invalid":           ci.ErrTrustInvalid,
		"token_invalid":           ci.ErrToken,
		"no_trust_match":          errors.New("other"),
	} {
		assert.Equal(t, want, ciReason(fmt.Errorf("wrapped: %w", err)))
	}
	assert.Equal(t, "b", firstNonEmpty("", "b", "c"))
	assert.Equal(t, "", firstNonEmpty("", ""))
}
