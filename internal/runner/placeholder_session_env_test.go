package runner

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/registry"
)

func applied(env SessionEnv, base ...string) map[string]string {
	out := map[string]string{}
	for _, e := range env.Apply(base, false, nil) {
		for i := 0; i < len(e); i++ {
			if e[i] == '=' {
				out[e[:i]] = e[i+1:]
				break
			}
		}
	}
	return out
}

func TestPlaceholderRunDropsAmbientCloudCredentials(t *testing.T) {
	for _, tc := range []struct {
		provider string
		ambient  []string
	}{
		{"gcp", []string{
			"GOOGLE_APPLICATION_CREDENTIALS", "GCE_METADATA_HOST", "GCE_METADATA_IP", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "GOOGLE_OAUTH_ACCESS_TOKEN",
			"CLOUDSDK_AUTH_ACCESS_TOKEN", "CLOUDSDK_CORE_ACCOUNT", "CLOUDSDK_CONFIG",
		}},
		{"azure", []string{
			"IDENTITY_ENDPOINT", "IDENTITY_HEADER", "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET",
			"AZURE_CLIENT_CERTIFICATE_PATH", "AZURE_CLIENT_CERTIFICATE_PASSWORD", "AZURE_USERNAME", "AZURE_PASSWORD",
			"AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST",
		}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			tmpl, err := registry.Get(tc.provider)
			require.NoError(t, err)
			env := PlaceholderSessionEnv(tmpl, map[string]string{"access_token": "placeholder-value"}, "http://127.0.0.1:1")

			var base []string
			for _, name := range tc.ambient {
				base = append(base, name+"=ambient")
			}
			base = append(base, "KEEP_ME=1")
			got := applied(env, base...)
			for _, name := range tc.ambient {
				if name == "GOOGLE_OAUTH_ACCESS_TOKEN" {
					assert.Equal(t, "placeholder-value", got[name])
					continue
				}
				assert.NotContains(t, got, name)
			}
			assert.Equal(t, "1", got["KEEP_ME"])
		})
	}
}

func TestPlaceholderRunLeavesOtherProvidersEnvAlone(t *testing.T) {
	tmpl, err := registry.Get("oauth-refresh")
	require.NoError(t, err)
	env := PlaceholderSessionEnv(tmpl, map[string]string{"access_token": "p"}, "http://127.0.0.1:1")
	assert.NotContains(t, env.Strip, "GOOGLE_APPLICATION_CREDENTIALS")
	assert.NotContains(t, env.Strip, "IDENTITY_ENDPOINT")
	assert.Contains(t, env.Strip, "OAUTH_ACCESS_TOKEN")
}

func withFoldedEnvNames(t *testing.T, fold bool) {
	t.Helper()
	old := foldEnvNames
	foldEnvNames = fold
	t.Cleanup(func() { foldEnvNames = old })
}

func TestEnvNamesAreCaseInsensitiveWhereTheSystemIs(t *testing.T) {
	tmpl, err := registry.Get("azure")
	require.NoError(t, err)
	env := PlaceholderSessionEnv(tmpl, map[string]string{"access_token": "p"}, "http://127.0.0.1:1")
	env.Set = append(env.Set, EnvAssign{"AZURE_CONFIG_DIR", "/run/empty"})
	base := []string{"Azure_Client_Secret=ambient", "azure_config_dir=/home/me/.azure", "Https_Proxy=http://corp", "KEEP_ME=1"}

	withFoldedEnvNames(t, true)
	got := env.Apply(base, false, nil)
	joined := strings.Join(got, "\n")
	assert.NotContains(t, joined, "ambient", "a differently cased name is still stripped")
	assert.NotContains(t, joined, "corp")
	assert.NotContains(t, joined, "/home/me/.azure", "the set value replaces a differently cased entry instead of sitting beside it")
	assert.Equal(t, 1, strings.Count(strings.ToUpper(joined), "AZURE_CONFIG_DIR="))
	assert.Contains(t, got, "AZURE_CONFIG_DIR=/run/empty")
	assert.Contains(t, got, "KEEP_ME=1")

	withFoldedEnvNames(t, false)
	got = env.Apply(base, false, nil)
	assert.Contains(t, got, "Azure_Client_Secret=ambient", "names are case-sensitive here")
}
