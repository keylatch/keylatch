package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	full := append([]string{"ci"}, args...)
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
