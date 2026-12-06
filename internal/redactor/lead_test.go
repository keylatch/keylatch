package redactor

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const leadSecret = "kltest-4eC39HqLyjWDarjtT1zdp7dc"

func leadPlan(t *testing.T) LeadPlan {
	t.Helper()
	plan, err := NewLeadPlan([][]byte{[]byte(leadSecret)}, 0x1234_5678_9abc)
	require.NoError(t, err)
	return plan
}

// What the scanner is given names no value and no encoding of one: only a tag
// of the first bytes of each.
func TestLeadPlanHoldsNoValue(t *testing.T) {
	body, err := json.Marshal(leadPlan(t))
	require.NoError(t, err)
	for _, v := range variantsOf([]byte(leadSecret)) {
		assert.NotContains(t, string(body), string(v.data[:min(len(v.data), 8)]), "the plan carries the start of %s", v.name)
	}
	assert.NotContains(t, string(body), leadSecret)
	assert.NotContains(t, string(body), base64.StdEncoding.EncodeToString([]byte(leadSecret)))
	assert.NotContains(t, string(body), hex.EncodeToString([]byte(leadSecret)))
}

func TestLeadScanFindsAWrittenValueAndItsEncodings(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "before.txt"), []byte(leadSecret), 0o600))
	snap, err := TakeSnapshot(root)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(filepath.Join(root, "raw.txt"), []byte("token="+leadSecret+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "b64.txt"), []byte("x"+base64.StdEncoding.EncodeToString([]byte(leadSecret))), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "hex.txt"), []byte(hex.EncodeToString([]byte(leadSecret))), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "clean.txt"), []byte("nothing to see here, only ordinary text"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "name-"+leadSecret+".txt"), []byte("x"), 0o600))

	plan := leadPlan(t)
	rep := LeadScan(plan, snap)
	assert.Empty(t, rep.Unavailable)
	assert.False(t, rep.Incomplete)

	m := NewMatcher([]byte(leadSecret))
	found := map[string]bool{}
	for _, h := range rep.Hits {
		if m.Contains(h.Data) {
			found[h.Path] = true
		}
	}
	assert.Equal(t, map[string]bool{"raw.txt": true, "b64.txt": true, "hex.txt": true, "name-" + leadSecret + ".txt": true}, found,
		"the holder of the value confirms exactly the files that carry it, and the file only the snapshot knew is left out")
}

func TestLeadScanStopsAtItsBoundsAndSaysSo(t *testing.T) {
	root := t.TempDir()
	snap, err := TakeSnapshot(root)
	require.NoError(t, err)
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, os.WriteFile(filepath.Join(root, name), []byte(leadSecret), 0o600))
	}
	plan := leadPlan(t)
	plan.MaxCandidates = 2
	rep := LeadScan(plan, snap)
	assert.True(t, rep.Incomplete, "a scan that stopped before looking at everything says so")
	assert.Len(t, rep.Hits, 2)

	plan = leadPlan(t)
	plan.MaxBytes = 4
	assert.True(t, LeadScan(plan, snap).Incomplete)
}

func TestLeadPlanRefusesAKeyOutOfRange(t *testing.T) {
	_, err := NewLeadPlan([][]byte{[]byte(leadSecret)}, 1)
	assert.Error(t, err)
	_, err = NewLeadPlan([][]byte{[]byte(strings.Repeat("a", maxTake+1))}, 5)
	assert.ErrorContains(t, err, "too long")
}

// skipWithoutUnreadableDirectories skips a test that needs a directory its own
// process cannot read: root reads every directory, and on Windows a mode of 0
// only marks a file read-only.
func skipWithoutUnreadableDirectories(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a mode of 0 does not make a directory unreadable on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
}

// A directory the run made unreadable does not end the walk: the files after it
// are still looked at, and the report says what could not be read.
func TestLeadScanKeepsWalkingPastAnUnreadableDirectory(t *testing.T) {
	skipWithoutUnreadableDirectories(t)
	root := t.TempDir()
	snap, err := TakeSnapshot(root)
	require.NoError(t, err)
	locked := filepath.Join(root, "a-locked")
	require.NoError(t, os.Mkdir(locked, 0o700))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	require.NoError(t, os.WriteFile(filepath.Join(root, "z.txt"), []byte("token="+leadSecret), 0o600))

	rep := LeadScan(leadPlan(t), snap)
	assert.True(t, rep.Incomplete)
	assert.Empty(t, rep.Unavailable)
	assert.Equal(t, []string{"a-locked"}, rep.Unreadable)
	require.Len(t, rep.Hits, 1)
	assert.Equal(t, "z.txt", rep.Hits[0].Path)
}

func TestScanChangedKeepsWalkingPastAnUnreadableDirectory(t *testing.T) {
	skipWithoutUnreadableDirectories(t)
	root := t.TempDir()
	snap, err := TakeSnapshot(root)
	require.NoError(t, err)
	locked := filepath.Join(root, "a-locked")
	require.NoError(t, os.Mkdir(locked, 0o700))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	require.NoError(t, os.WriteFile(filepath.Join(root, "z.txt"), []byte(leadSecret), 0o600))

	got, err := NewMatcher([]byte(leadSecret)).ScanChanged(snap, ScanReport)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a-locked")
	require.Len(t, got, 1)
	assert.Equal(t, filepath.Join(root, "z.txt"), got[0].Path)
}
