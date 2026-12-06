package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupVaultMoveStopsWhenTheInventoryFails(t *testing.T) {
	f := newMigrateFixture(t)
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	require.NoError(t, os.WriteFile(bad, []byte("version: 7\n"), 0o600))

	out, err := runMigrateCLI(t, "", "--to", "bw", "--map", bad)
	requireExitCode(t, err, exitcode.UserError)
	assert.NotContains(t, out, "planned the move", "no plan means nothing is imported")
	assert.Zero(t, f.store.puts)
}
