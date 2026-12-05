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
// to. For a built-in public-cloud resource they are that resource's hosts, and
// the policy's api_hosts may only narrow them. For any other resource api_hosts
// defines them and is required. A trailing "/" and "/.default" on the resource
// are ignored.
func AzureHosts(p *config.AzureMintPolicy) ([]string, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: the connection has no mint.azure policy", mint.ErrDenied)
	}
	key := normalizeAzureResource(p.Resource)
	if key == azureSQLResource {
		return nil, fmt.Errorf("%w: mint.azure: resource %q is used over TDS, not HTTP, so a placeholder session cannot serve it", mint.ErrInvalidProviderPolicy, p.Resource)
	}
	table, known := azureResourceHosts[key]
	if len(p.APIHosts) > 0 {
		if known {
			for _, h := range p.APIHosts {
				if !slices.ContainsFunc(table, func(pattern string) bool { return hostWithin(h, pattern) }) {
					return nil, fmt.Errorf("%w: mint.azure: api_hosts %q is not among the hosts that take %q tokens (%s); api_hosts may only narrow them", mint.ErrInvalidProviderPolicy, h, p.Resource, strings.Join(table, ", "))
				}
			}
		}
		return slices.Clone(p.APIHosts), nil
	}
	if !known {
		return nil, fmt.Errorf("%w: mint.azure: api_hosts is required for resource %q: name the hosts that take the token", mint.ErrInvalidProviderPolicy, p.Resource)
	}
	return slices.Clone(table), nil
}

// hostWithin reports whether every host the pattern host names is also named by
// pattern. An exact host is within a wildcard that has it as a subdomain; a
// wildcard is within an equal or broader one.
func hostWithin(host, pattern string) bool {
	host, pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ":443")), strings.ToLower(pattern)
	if host == pattern {
		return true
	}
	base, wild := strings.CutPrefix(pattern, "*.")
	if !wild {
		return false
	}
	name := strings.TrimPrefix(host, "*.")
	return strings.HasSuffix(name, "."+base) && len(name) > len(base)+1
}

func normalizeAzureResource(resource string) string {
	r := strings.ToLower(strings.TrimSpace(resource))
	r = strings.TrimRight(r, "/")
	r = strings.TrimSuffix(r, "/.default")
	return strings.TrimRight(r, "/")
}
