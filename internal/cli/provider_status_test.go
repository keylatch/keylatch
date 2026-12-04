package cli_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/registry/liveproven"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHelpTopicProvidersStatus checks that the provider listing labels each
// template live-proven or community from release-checks/live-proven.json.
func TestHelpTopicProvidersStatus(t *testing.T) {
	registryTestSetup(t)
	out := runHelpTopic(t, "providers")

	rows := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			rows[f[0]] = f
		}
	}
	require.Contains(t, out, "Status")
	for _, tmpl := range registry.List() {
		f, ok := rows[tmpl.Provider]
		require.Truef(t, ok, "provider %s is missing from the listing", tmpl.Provider)
		assert.Equalf(t, liveproven.Status(tmpl.Provider), f[len(f)-1], "status of %s", tmpl.Provider)
	}
	for _, id := range liveproven.IDs() {
		_, err := registry.Get(id)
		assert.NoErrorf(t, err, "live-proven template %s must be a registered template", id)
	}
}

var catalogRow = regexp.MustCompile("^\\| .+ \\| `([^`]+)` \\| .+ \\| .+ \\| (live-proven|community) \\|$")

// TestProviderCatalogStatus keeps docs/provider-template-catalog.md in step
// with the registry and with release-checks/live-proven.json: every registered
// template has one row, and only the live-proven ones are not marked community.
func TestProviderCatalogStatus(t *testing.T) {
	registryTestSetup(t)
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "provider-template-catalog.md"))
	require.NoError(t, err)

	seen := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		// A Windows checkout may end lines with CRLF.
		if m := catalogRow.FindStringSubmatch(strings.TrimSuffix(line, "\r")); m != nil {
			_, dup := seen[m[1]]
			assert.Falsef(t, dup, "catalog lists %s twice", m[1])
			seen[m[1]] = m[2]
		}
	}
	for _, tmpl := range registry.List() {
		got, ok := seen[tmpl.Provider]
		if !assert.Truef(t, ok, "catalog has no row for %s", tmpl.Provider) {
			continue
		}
		assert.Equalf(t, liveproven.Status(tmpl.Provider), got, "catalog status of %s", tmpl.Provider)
		delete(seen, tmpl.Provider)
	}
	for id := range seen {
		t.Errorf("catalog row %s is not a registered template", id)
	}
}
