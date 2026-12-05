package regvalidate

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestProviderTemplatesAreValid validates every provider template in the tree
// against the schema, and rejects scaffold markers. CI runs it in place of a
// command that validated one file.
func TestProviderTemplatesAreValid(t *testing.T) {
	root := filepath.Join("..", "..", "..", "templates", "providers")
	n := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		n++
		t.Run(filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator))), func(t *testing.T) {
			if err := ValidateTemplatePath(path); err != nil {
				t.Error(err)
			}
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no provider templates found")
	}
}
