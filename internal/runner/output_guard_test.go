package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const guardToken = "tok-Zq8x+Yw3Rt5Uv7Bn9Cm1Dk2Fh4Gj6Lp0"

func runGuarded(t *testing.T, script, dir string, scan redactor.ScanPolicy) (string, string, int) {
	t.Helper()
	var out, errOut strings.Builder
	g := newOutputGuard(&out, &errOut, dir, scan, []byte(guardToken))
	//nolint:gosec // G204: the script is a test fixture.
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "TEST_API_KEY="+guardToken)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = g.Stdout(), g.Stderr()
	require.NoError(t, cmd.Run())
	leaked := g.Finish()
	return out.String(), errOut.String(), leaked
}

func TestOutputGuardCatchesEncodedLeaks(t *testing.T) {
	scripts := map[string]string{
		"raw":         `printf '%s\n' "$TEST_API_KEY"`,
		"base64":      `printf '%s' "$TEST_API_KEY" | base64`,
		"base64-pad":  `printf 'user:%s!' "$TEST_API_KEY" | base64`,
		"hex":         `printf '%s' "$TEST_API_KEY" | od -An -v -tx1 | tr -d ' \n'`,
		"hex-upper":   `printf '%s' "$TEST_API_KEY" | od -An -v -tx1 | tr -d ' \n' | tr a-f A-F`,
		"url":         `printf '%s' "$TEST_API_KEY" | od -An -v -tx1 | tr -d '\n' | tr -s ' ' '%'`,
		"stderr":      `printf '%s' "$TEST_API_KEY" >&2`,
		"split-write": `printf '%s' "${TEST_API_KEY%"${TEST_API_KEY#??????}"}"; sleep 0.05; printf '%s' "${TEST_API_KEY#??????}"`,
	}
	for name, script := range scripts {
		t.Run(name, func(t *testing.T) {
			out, errOut, _ := runGuarded(t, script, t.TempDir(), redactor.ScanReport)
			assert.Contains(t, out+errOut, redactor.Marker)
			for _, v := range []string{guardToken, "Zq8x", "Zq8x+Yw3"} {
				assert.NotContains(t, out+errOut, v)
			}
		})
	}
}

func TestOutputGuardLeavesOrdinaryOutput(t *testing.T) {
	out, _, leaked := runGuarded(t, `echo hello world`, t.TempDir(), redactor.ScanReport)
	assert.Equal(t, "hello world\n", out)
	assert.Zero(t, leaked)
}

func TestOutputGuardReportsFilesWrittenByChild(t *testing.T) {
	dir := t.TempDir()
	_, errOut, leaked := runGuarded(t, `printf '%s' "$TEST_API_KEY" | base64 > leak.b64; echo fine > ok.txt`, dir, redactor.ScanReport)
	assert.Equal(t, 1, leaked)
	assert.Contains(t, errOut, "leak.b64")
	assert.NotContains(t, errOut, guardToken)
	b, err := os.ReadFile(filepath.Join(dir, "ok.txt"))
	require.NoError(t, err)
	assert.Equal(t, "fine\n", string(b))
}

func TestOutputGuardRedactsFilesWhenAsked(t *testing.T) {
	dir := t.TempDir()
	_, _, leaked := runGuarded(t, `printf 'key=%s\n' "$TEST_API_KEY" > .env.leak`, dir, redactor.ScanRedact)
	assert.Equal(t, 1, leaked)
	b, err := os.ReadFile(filepath.Join(dir, ".env.leak"))
	require.NoError(t, err)
	assert.Equal(t, "key="+redactor.Marker+"\n", string(b))
}
