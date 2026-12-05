package cli

import (
	"context"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/stretchr/testify/require"
)

// TestEmbeddedCatalogIsValid checks the catalog entries built into the binary:
// every entry file parses, ids are not provider template ids, and ids and
// aliases are unique. CI runs it in place of a catalog validation command.
func TestEmbeddedCatalogIsValid(t *testing.T) {
	require.NoError(t, registry.InitFromConfig(context.Background(), os.Getenv))
	entries, err := appcatalog.LoadEmbedded(isTemplateID)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
}
