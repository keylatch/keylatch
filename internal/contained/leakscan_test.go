package contained

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/redactor"
)

const scanSecret = "kltest-4eC39HqLyjWDarjtT1zdp7dc"

func scanPlan(t *testing.T) *redactor.LeadPlan {
	t.Helper()
	plan, err := redactor.NewLeadPlan([][]byte{[]byte(scanSecret)}, 0xabcdef12345)
	require.NoError(t, err)
	return &plan
}

func TestSpecRefusesAScanPlanOutOfBounds(t *testing.T) {
	plan := scanPlan(t)
	plan.MaxBytes = 1 << 30
	spec := Spec{Argv: []string{"true"}, Scan: plan}
	assert.ErrorContains(t, spec.validate(false), "scan of the project")
}

// A project that cannot be read says so; the run is not reported clean.
func TestAScanOfAnUnreadableProjectIsUnavailable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a directory the account cannot read needs an unprivileged unix account")
	}
	project := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(project, "sub"), 0o700))
	require.NoError(t, os.Chmod(filepath.Join(project, "sub"), 0))
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(project, "sub"), 0o700) })

	plan := scanPlan(t)
	before, why := prepareScan(true, project)
	rep := finishScan(true, plan, before, why)
	require.NotNil(t, rep)
	assert.NotEmpty(t, rep.Unavailable, "the scan says it could not look")
	assert.Empty(t, rep.Hits)

	assert.Nil(t, finishScan(false, nil, nil, ""), "a run that asked for no scan has no report")
	missing, why := prepareScan(true, filepath.Join(project, "gone"))
	assert.Nil(t, missing)
	assert.NotEmpty(t, finishScan(true, plan, missing, why).Unavailable)
}

func TestAScanFindsWhatTheRunWrote(t *testing.T) {
	project := t.TempDir()
	plan := scanPlan(t)
	before, why := prepareScan(true, project)
	require.Empty(t, why)
	require.NoError(t, os.WriteFile(filepath.Join(project, "out.txt"), []byte("key: "+scanSecret), 0o600))
	rep := finishScan(true, plan, before, "")
	require.NotNil(t, rep)
	m := redactor.NewMatcher([]byte(scanSecret))
	var confirmed int
	for _, h := range rep.Hits {
		if m.Contains(h.Data) {
			confirmed++
			assert.Equal(t, "out.txt", h.Path)
		}
	}
	assert.Equal(t, 1, confirmed)
}
