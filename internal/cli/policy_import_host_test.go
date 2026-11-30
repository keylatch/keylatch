package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const importYAML = `
schema_version: 2
defaults:
  caller:
    agent: { runtimes: [gateway, placeholder, adapter, minted], approval: auto_if_contained }
connections:
  stripe:
    hosts: ["api.stripe.com"]
    egress: { allow: [registry.npmjs.org, evil.example] }
    callers:
      agent: { runtimes: [placeholder, contained], approval: ask }
`

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}
