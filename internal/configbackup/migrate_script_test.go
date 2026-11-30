package configbackup

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The one-off migration script rewrites archives; this checks that what it
// writes is an archive Decode accepts, with the policy document migrated.
func TestMigrationScriptWritesAnArchiveDecodeAccepts(t *testing.T) {
	for _, tool := range []string{"bash", "jq", "tar"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	oldTier := "D" + "3"
	doc := `{"schema_version":2,"connection":"x","default":"deny","callers":{"agent":{"allow":true,"tiers":["` + oldTier + `"]}}}`
	raw, err := Encode([]File{
		{Name: SlotConfig, Data: []byte(`{}`)},
		{Name: SlotPolicyDir + "/x.json", Data: []byte(doc)},
	}, "test", time.Now())
	require.NoError(t, err)
	dir := t.TempDir()
	in, out := filepath.Join(dir, "old.tar"), filepath.Join(dir, "new.tar")
	require.NoError(t, os.WriteFile(in, raw, 0o600))

	script, err := filepath.Abs("../../scripts/oneoff/migrate-runtime-names.sh")
	require.NoError(t, err)
	// Relative archive names: GNU tar on Windows reads the "C:" of an absolute
	// path as a remote host.
	cmd := exec.Command("bash", script, "--archive", "old.tar", "--out", "new.tar")
	cmd.Dir = dir
	res, err := cmd.CombinedOutput()
	require.NoError(t, err, string(res))

	a, err := ReadFile(out)
	require.NoError(t, err)
	var got string
	for _, f := range a.Files {
		if f.Name == SlotPolicyDir+"/x.json" {
			got = string(f.Data)
			assert.NoError(t, CheckEntry(f), "the migrated document passes the restore checks")
		}
	}
	assert.Contains(t, got, `"runtimes"`)
	assert.NotContains(t, got, "tiers")
}
