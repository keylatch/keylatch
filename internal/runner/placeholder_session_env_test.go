package runner

import (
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
		{"gcp", []string{"GOOGLE_APPLICATION_CREDENTIALS", "GCE_METADATA_HOST", "GCE_METADATA_IP", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "GOOGLE_OAUTH_ACCESS_TOKEN"}},
		{"azure", []string{"IDENTITY_ENDPOINT", "IDENTITY_HEADER"}},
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
