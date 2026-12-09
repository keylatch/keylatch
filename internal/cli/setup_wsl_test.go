package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetupOnWSLShowsTheNoticeBeforeAnythingIsSaved(t *testing.T) {
	stubSetup(t, readyBW)
	setupOnWSL = func() bool { return true }
	cbScriptStdin(t, "\n")
	out, stderr, err := cbRun(t, "setup", "--broker=no", "--no-daemon-start")
	require.NoError(t, err, stderr)
	notice, vault := strings.Index(out, wslNotice), strings.Index(out, "== ")
	require.GreaterOrEqual(t, notice, 0, out)
	assert.Less(t, notice, vault, "the notice comes before the first step")
	assert.Contains(t, wslNotice, "may be able to")
}

func TestSetupOnWSLNonInteractiveAddsAWarningOnly(t *testing.T) {
	stubSetup(t, readyBW)
	setupOnWSL = func() bool { return true }
	stdout, stderr, err := cbRun(t, "setup", "--vault", "bitwarden", "--broker=no", "--no-daemon-start", "--non-interactive")
	require.NoError(t, err, stderr)
	assert.Empty(t, stdout)
	var res setupResult
	require.NoError(t, json.Unmarshal([]byte(lastLine(stderr)), &res), stderr)
	assert.True(t, res.OK)
	assert.Contains(t, res.Warnings, wslNotice)
}

func TestSetupOffWSLShowsNoNotice(t *testing.T) {
	stubSetup(t, readyBW)
	_, stderr, err := cbRun(t, "setup", "--vault", "bitwarden", "--broker=no", "--no-daemon-start", "--non-interactive")
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, wslNotice)
}
