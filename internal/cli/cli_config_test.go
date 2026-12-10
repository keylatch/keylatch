package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/config"
)

func TestDescribeConfigErrorVersion(t *testing.T) {
	newer := describeConfigError("/c.json", &config.VersionMismatch{Got: 2, Want: 1}).Error()
	assert.Contains(t, newer, "upgrade keylatch")
	assert.NotContains(t, newer, "mv ", "a newer keylatch's config must not be thrown away")

	older := describeConfigError("/c.json", &config.VersionMismatch{Got: 0, Want: 1}).Error()
	assert.Contains(t, older, "mv '/c.json' '/c.json.bak'")
	assert.NotContains(t, older, "set \"version\"")
}

func TestDescribeConfigErrorQuotesThePath(t *testing.T) {
	got := describeConfigError("/a b/it's.json", assert.AnError).Error()
	assert.Contains(t, got, `mv '/a b/it'\''s.json' '/a b/it'\''s.json.bak'`)
}

func TestDescribeConfigErrorSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks are checked on Unix")
	}
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target.json"), filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))
	require.NoError(t, os.Symlink(target, link))
	_, err := readOperatorFile(link)
	require.Error(t, err)
	assert.ErrorContains(t, describeConfigError(link, err), "a symlink or directory is refused")
}
