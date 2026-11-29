package cli_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/cli"
)

func TestBackendListJSONMatchesTierPolicy(t *testing.T) {
	root := cli.NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"backend", "list", "--json"})
	require.NoError(t, root.Execute())

	var rows []struct {
		ID   string `json:"id"`
		Tier string `json:"tier"`
		Note string `json:"note"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &rows))
	require.Len(t, rows, 16)

	tiers := map[string]string{}
	for _, r := range rows {
		tiers[r.ID] = r.Tier
		assert.NotEmpty(t, r.Note, r.ID)
		if r.ID == "op-connect" {
			assert.Contains(t, r.Note, "no live suite has passed yet")
			assert.NotContains(t, r.Note, "duplicate")
		}
	}
	want := map[string]string{
		"bw": "supported", "op": "supported", "file": "unavailable",
		"vault": "supported", "aws-sm": "supported", "sops": "supported",
		"gcp-sm": "community", "azure-kv": "community",
		"doppler": "community", "infisical": "community", "op-connect": "community", "bws": "community",
		"keychain": "deprecated", "keeper": "deprecated", "lastpass": "deprecated", "proton-pass": "deprecated",
	}
	assert.Equal(t, want, tiers)
}

func TestBackendListTable(t *testing.T) {
	root := cli.NewRootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"backend", "list"})
	require.NoError(t, root.Execute())
	assert.Contains(t, out.String(), "TIER")
	assert.Contains(t, out.String(), "deprecated")
}
