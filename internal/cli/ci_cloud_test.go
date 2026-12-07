package cli

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
)

func setCloud(t *testing.T, cloud *config.CICloud) {
	t.Helper()
	path := os.Getenv("KEYLATCH_CONFIG")
	cfg, err := config.Load(path)
	require.NoError(t, err)
	cfg.CI.Trust[0].Cloud = cloud
	require.NoError(t, config.Save(path, cfg))
}
