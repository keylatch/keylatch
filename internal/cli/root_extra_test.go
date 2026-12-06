package cli

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoot_LogLevelFlagSetsTheDefaultLogger(t *testing.T) {
	cdIsolate(t)
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	ctx := context.Background()

	for _, tc := range []struct {
		level                       string
		debug, info, warn, errLevel bool
	}{
		{"debug", true, true, true, true},
		{"info", false, true, true, true},
		{"warn", false, false, true, true},
		{"error", false, false, false, true},
		{"WARN", false, false, true, true},
		{"nonsense", false, true, true, true},
	} {
		res := cdExec(t, NewRootCommand(), nil, "gateway", "status", "--log-level", tc.level)
		require.NoError(t, res.e, tc.level)
		l := slog.Default()
		assert.Equal(t, tc.debug, l.Enabled(ctx, slog.LevelDebug), "%s debug", tc.level)
		assert.Equal(t, tc.info, l.Enabled(ctx, slog.LevelInfo), "%s info", tc.level)
		assert.Equal(t, tc.warn, l.Enabled(ctx, slog.LevelWarn), "%s warn", tc.level)
		assert.Equal(t, tc.errLevel, l.Enabled(ctx, slog.LevelError), "%s error", tc.level)
	}
}

func TestIsDoctorHintSuppressed_HelpAndVersionRequests(t *testing.T) {
	cdIsolate(t)
	root := NewRootCommand()
	sub, _, err := root.Find([]string{"gateway", "status"})
	require.NoError(t, err)
	assert.False(t, IsDoctorHintSuppressed(sub), "an ordinary failure gets the hint")

	res := cdExec(t, root, nil, "gateway", "status", "--help")
	require.NoError(t, res.e)
	assert.True(t, strings.Contains(res.out, "gateway status") || strings.Contains(res.out, "Usage"), res.out)
	assert.True(t, IsDoctorHintSuppressed(sub), "--help needs no hint")

	other := NewRootCommand()
	sub, _, err = other.Find([]string{"gateway", "status"})
	require.NoError(t, err)
	require.NoError(t, other.Flags().Set("version", "true"))
	assert.True(t, IsDoctorHintSuppressed(sub), "--version needs no hint")

	doctor, _, err := NewRootCommand().Find([]string{"doctor"})
	require.NoError(t, err)
	assert.True(t, IsDoctorHintSuppressed(doctor), "the doctor does not point at itself")
}

func TestRunDryRun_NamesTheRuntimeItWouldStartInTheEnvironment(t *testing.T) {
	cdIsolate(t)
	for _, mode := range []string{"placeholder", "adapter", "contained"} {
		res := cdExec(t, NewRootCommand(), nil, "run", "openai", "--runtime", mode, "--dry-run", "--json", "--", "echo", "hi")
		require.NoError(t, res.e, mode)
		var doc struct {
			OK   bool `json:"ok"`
			Plan struct {
				Runtime  string   `json:"runtime"`
				EnvAdded []string `json:"env_added"`
				Argv     []string `json:"argv"`
			} `json:"plan"`
		}
		require.NoError(t, json.Unmarshal([]byte(res.out), &doc), res.out)
		assert.True(t, doc.OK, mode)
		assert.Equal(t, mode, doc.Plan.Runtime)
		assert.Equal(t, []string{"KEYLATCH_RUNTIME=" + mode}, doc.Plan.EnvAdded, mode)
		assert.Equal(t, []string{"echo", "hi"}, doc.Plan.Argv)
	}
}
