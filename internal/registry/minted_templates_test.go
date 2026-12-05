package registry

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMintingTemplatesAreServedThroughPlaceholders(t *testing.T) {
	for _, provider := range []string{"gcp", "azure", "oauth-refresh", "github-app"} {
		t.Run(provider, func(t *testing.T) {
			tmpl, err := Get(provider)
			require.NoError(t, err)
			assert.Empty(t, tmpl.Unavailable)
			assert.Equal(t, RuntimePlaceholder, tmpl.RuntimeSupport.Preferred)
			assert.Equal(t, []RuntimeMode{RuntimePlaceholder}, tmpl.RuntimeSupport.Supported)
			assert.NotEmpty(t, tmpl.MintedFields)
			require.NoError(t, ValidateBindings(tmpl))
		})
	}
}

func TestTokenTemplatesBindTheAccessTokenToABearerHeader(t *testing.T) {
	for provider, hosts := range map[string][]string{
		"gcp":   {"*.googleapis.com"},
		"azure": {"management.azure.com", "graph.microsoft.com", "*.vault.azure.net", "*.blob.core.windows.net", "*.queue.core.windows.net", "*.table.core.windows.net", "*.file.core.windows.net", "*.dfs.core.windows.net"},
	} {
		t.Run(provider, func(t *testing.T) {
			tmpl, err := Get(provider)
			require.NoError(t, err)
			assert.Equal(t, []string{"access_token"}, tmpl.MintedFields)
			assert.ElementsMatch(t, hosts, tmpl.Hosts)
			require.NotEmpty(t, tmpl.Slots)
			var slotHosts []string
			for _, s := range tmpl.Slots {
				assert.Equal(t, Slot{Field: "access_token", In: SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: s.Hosts}, s)
				slotHosts = append(slotHosts, s.Hosts...)
			}
			assert.ElementsMatch(t, hosts, slotHosts)
			assert.Equal(t, EnvProd, tmpl.EnvClass.Default)
		})
	}

	gcp, err := Get("gcp")
	require.NoError(t, err)
	assert.Equal(t, PlaceholderShape{Prefix: "ya29.", MinLength: 120}, gcp.PlaceholderShape)
	assert.Equal(t, []InjectionRule{{EnvVar: "GOOGLE_OAUTH_ACCESS_TOKEN", Source: "access_token"}}, gcp.InjectionRules)

	azure, err := Get("azure")
	require.NoError(t, err)
	assert.Equal(t, PlaceholderShape{MinLength: 40}, azure.PlaceholderShape)
	assert.Empty(t, azure.InjectionRules)
}

func TestOAuthTemplateLeavesItsHostsToThePolicy(t *testing.T) {
	tmpl, err := Get("oauth-refresh")
	require.NoError(t, err)
	assert.Empty(t, tmpl.Hosts)
	assert.Empty(t, tmpl.Slots)
	assert.Equal(t, PlaceholderShape{MinLength: 40}, tmpl.PlaceholderShape)
	assert.Equal(t, []string{"access_token"}, tmpl.MintedFields)
	_, bound := tmpl.Binding()
	assert.False(t, bound, "without api_hosts nothing is bound")

	tmpl.Hosts = []string{"api.example.com"}
	tmpl.Slots = []Slot{{Field: "access_token", In: SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.example.com"}}}
	require.NoError(t, ValidateBindings(tmpl))
}

func TestHostlessSlotsAreStillRefused(t *testing.T) {
	tmpl, err := Get("oauth-refresh")
	require.NoError(t, err)
	tmpl.Slots = []Slot{{Field: "access_token", In: SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: []string{"api.example.com"}}}
	assert.Error(t, ValidateBindings(tmpl), "a slot needs template hosts")
}

func TestAWSAndVaultAreUnavailable(t *testing.T) {
	want := map[string]string{
		"aws":             "AWS signs every request with the secret key inside the command, so Keylatch cannot keep the key out of the command; the placeholder runtime does not serve AWS yet.",
		"hashicorp-vault": "Vault dynamic secrets are database or AWS credentials that the command uses itself; the placeholder runtime cannot keep them out of the command yet.",
	}
	for provider, reason := range want {
		tmpl, err := Get(provider)
		require.NoError(t, err)
		assert.Equal(t, reason, tmpl.Unavailable, provider)
		assert.NotEqual(t, RuntimeMinted, tmpl.RuntimeSupport.Preferred, provider)
		assert.False(t, slices.Contains(tmpl.RuntimeSupport.Supported, RuntimeMinted), provider)
		assert.NotContains(t, tmpl.Description, "--runtime minted", provider)
	}
}

func TestNoTemplateMentionsTheMintedRuntimeFlag(t *testing.T) {
	for _, tmpl := range List() {
		assert.NotEqual(t, RuntimeMinted, tmpl.RuntimeSupport.Preferred, tmpl.Provider)
		assert.NotContains(t, tmpl.Description, "--runtime minted", tmpl.Provider)
		assert.NotContains(t, tmpl.RuntimeSupport.RuntimeReason, "--runtime minted", tmpl.Provider)
	}
}
