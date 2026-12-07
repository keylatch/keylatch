package cli_test

import (
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUICmd_Registered(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	ui, _, err := root.Find([]string{"ui"})
	require.NoError(t, err)
	assert.Equal(t, "ui", ui.Name())
}

func TestUICmd_Flags(t *testing.T) {
	t.Parallel()
	root := cli.NewRootCommand()
	uiCmd, _, err := root.Find([]string{"ui"})
	require.NoError(t, err)

	assert.NotNil(t, uiCmd.Flags().Lookup("port"))
	assert.NotNil(t, uiCmd.Flags().Lookup("demo"))
	assert.NotNil(t, uiCmd.Flags().Lookup("no-open"))
	assert.NotNil(t, uiCmd.Flags().Lookup("unsafe-bind-all"))
	assert.NotNil(t, uiCmd.Flags().Lookup("scope"))
}
