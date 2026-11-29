package manifest_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/manifest"
)

// docStatus maps the status column of docs/runtime-modes.md to a manifest
// status. "Supported (Linux)" is Supported with a platform caveat.
func docStatus(cell string) manifest.Status {
	cell = strings.ToLower(strings.TrimSpace(cell))
	switch {
	case strings.HasPrefix(cell, "supported"):
		return manifest.Supported
	case strings.HasPrefix(cell, "unavailable"):
		return manifest.Unavailable
	case strings.HasPrefix(cell, "preview"):
		return manifest.Preview
	case strings.HasPrefix(cell, "experimental"):
		return manifest.Experimental
	}
	return manifest.Status(cell)
}

var modeRow = regexp.MustCompile("^\\| `([a-z_]+)` \\| ([^|]+) \\|")

// TestRuntimeModesDocMatchesManifest fails when the runtime-modes table
// says something about a mode that the support manifest does not.
func TestRuntimeModesDocMatchesManifest(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "runtime-modes.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Current()
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		g := modeRow.FindStringSubmatch(line)
		if g == nil {
			continue
		}
		id, want := g[1], docStatus(g[2])
		e, ok := m.Lookup(id)
		if !ok || e.Category != manifest.CategoryRuntime {
			t.Errorf("docs/runtime-modes.md lists %q, which is not a runtime in the manifest", id)
			continue
		}
		seen[id] = true
		if e.Status != want {
			t.Errorf("docs/runtime-modes.md says %q is %s; the manifest says %s", id, want, e.Status)
		}
		linuxOnly := strings.Contains(strings.ToLower(g[2]), "linux")
		if linuxOnly != strings.Contains(e.Note, "Supported on Linux") && e.Status == manifest.Supported {
			t.Errorf("%q: the doc and the manifest note disagree about a Linux-only caveat", id)
		}
	}
	for _, id := range []string{"gateway_typed", "gateway_sdk", "minted", "placeholder", "contained", "gateway_proxy"} {
		if !seen[id] {
			t.Errorf("docs/runtime-modes.md has no row for %q", id)
		}
	}
}
