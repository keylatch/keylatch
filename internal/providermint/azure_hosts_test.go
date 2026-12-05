package providermint_test

import (
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAzureHostsTable(t *testing.T) {
	storage := []string{"*.blob.core.windows.net", "*.queue.core.windows.net", "*.table.core.windows.net", "*.file.core.windows.net", "*.dfs.core.windows.net"}
	for resource, want := range map[string][]string{
		"https://management.azure.com":        {"management.azure.com"},
		"https://management.core.windows.net": {"management.azure.com"},
		"https://graph.microsoft.com":         {"graph.microsoft.com"},
		"https://vault.azure.net":             {"*.vault.azure.net"},
		"https://storage.azure.com":           storage,
		"HTTPS://Management.Azure.com":        {"management.azure.com"},
	} {
		for _, suffix := range []string{"", "/", "/.default", "//.default", "/.default/"} {
			t.Run(resource+suffix, func(t *testing.T) {
				hosts, err := providermint.AzureHosts(&config.AzureMintPolicy{Resource: resource + suffix})
				require.NoError(t, err)
				assert.Equal(t, want, hosts)
				for _, h := range hosts {
					require.NoError(t, registry.ValidateHostPattern(h))
				}
			})
		}
	}
}

func TestAzureHostsAPIHostsOverride(t *testing.T) {
	hosts, err := providermint.AzureHosts(&config.AzureMintPolicy{Resource: "https://vault.azure.net", APIHosts: []string{"myvault.vault.usgovcloudapi.net"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"myvault.vault.usgovcloudapi.net"}, hosts)

	hosts, err = providermint.AzureHosts(&config.AzureMintPolicy{Resource: "api://custom-app", APIHosts: []string{"api.example.com"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"api.example.com"}, hosts)
}

func TestAzureHostsRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *config.AzureMintPolicy
		is   error
	}{
		{"unknown resource", &config.AzureMintPolicy{Resource: "api://custom-app"}, mint.ErrInvalidProviderPolicy},
		{"client id as resource", &config.AzureMintPolicy{Resource: "0c1f8f0e-0000-0000-0000-000000000000"}, mint.ErrInvalidProviderPolicy},
		{"sql", &config.AzureMintPolicy{Resource: "https://database.windows.net/"}, mint.ErrInvalidProviderPolicy},
		{"sql default scope", &config.AzureMintPolicy{Resource: "https://database.windows.net/.default"}, mint.ErrInvalidProviderPolicy},
		{"sql with api_hosts", &config.AzureMintPolicy{Resource: "https://database.windows.net", APIHosts: []string{"a.example.com"}}, mint.ErrInvalidProviderPolicy},
		{"no policy", nil, mint.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := providermint.AzureHosts(tc.p)
			assert.ErrorIs(t, err, tc.is)
		})
	}
	_, err := providermint.AzureHosts(&config.AzureMintPolicy{Resource: "api://custom-app"})
	assert.Contains(t, err.Error(), "api_hosts")
}
