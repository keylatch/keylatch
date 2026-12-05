//go:build !experimental

package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/cli"
)

// TestCLIReferenceHasNoDrift keeps docs/cli-reference.md equal to the command
// tree: the Commands section between the markers is generated from it.
// KEYLATCH_UPDATE_REFERENCE=1 rewrites the section.
func TestCLIReferenceHasNoDrift(t *testing.T) {
	path := filepath.Join(repoRoot(t), "docs", "cli-reference.md")
	data, err := os.ReadFile(path) //nolint:gosec // G304: repository file
	require.NoError(t, err)
	doc := lf(data)
	begin := strings.Index(doc, cli.ReferenceBegin)
	end := strings.Index(doc, cli.ReferenceEnd)
	require.True(t, begin >= 0 && end > begin, "docs/cli-reference.md needs %s and %s", cli.ReferenceBegin, cli.ReferenceEnd)

	want := "\n" + cli.ReferenceMarkdown(cli.NewRootCommand())
	got := doc[begin+len(cli.ReferenceBegin) : end]
	if os.Getenv("KEYLATCH_UPDATE_REFERENCE") == "1" {
		out := doc[:begin+len(cli.ReferenceBegin)] + want + doc[end:]
		require.NoError(t, os.WriteFile(path, []byte(out), 0o644)) //nolint:gosec // G306: a documentation file
		return
	}
	require.Equal(t, want, got, "docs/cli-reference.md is out of date; run: KEYLATCH_UPDATE_REFERENCE=1 go test ./internal/cli -run TestCLIReferenceHasNoDrift")
}
