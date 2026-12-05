package providermint

import (
	"fmt"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/mint"
)

// azureStorageHosts are the public-cloud storage service hosts.
var azureStorageHosts = []string{
	"*.blob.core.windows.net", "*.queue.core.windows.net", "*.table.core.windows.net",
	"*.file.core.windows.net", "*.dfs.core.windows.net",
}

// azureResourceHosts maps the well-known public-cloud resources to the hosts
// that take their tokens.
var azureResourceHosts = map[string][]string{
	"https://management.azure.com":        {"management.azure.com"},
	"https://management.core.windows.net": {"management.azure.com"},
	"https://graph.microsoft.com":         {"graph.microsoft.com"},
	"https://vault.azure.net":             {"*.vault.azure.net"},
	"https://storage.azure.com":           azureStorageHosts,
}

// azureSQLResource is the resource of SQL tokens, which SQL clients send over
// TDS and not HTTP, so no host can take them through a placeholder session.
const azureSQLResource = "https://database.windows.net"

// AzureHosts returns the hosts a placeholder session may send an Azure token
// to. The policy's api_hosts win; otherwise the resource must be a known Azure
// service. A trailing "/" and "/.default" on the resource are ignored.
func AzureHosts(p *config.AzureMintPolicy) ([]string, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: the connection has no mint.azure policy", mint.ErrDenied)
	}
	key := normalizeAzureResource(p.Resource)
	if key == azureSQLResource {
		return nil, fmt.Errorf("%w: mint.azure: resource %q is used over TDS, not HTTP, so a placeholder session cannot serve it", mint.ErrInvalidProviderPolicy, p.Resource)
	}
	if len(p.APIHosts) > 0 {
		return slices.Clone(p.APIHosts), nil
	}
	hosts, ok := azureResourceHosts[key]
	if !ok {
		return nil, fmt.Errorf("%w: mint.azure: api_hosts is required for resource %q: name the hosts that take the token", mint.ErrInvalidProviderPolicy, p.Resource)
	}
	return slices.Clone(hosts), nil
}

func normalizeAzureResource(resource string) string {
	r := strings.ToLower(strings.TrimSpace(resource))
	r = strings.TrimRight(r, "/")
	r = strings.TrimSuffix(r, "/.default")
	return strings.TrimRight(r, "/")
}
