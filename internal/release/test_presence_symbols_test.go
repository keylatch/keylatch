package release_test

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// daemonSymbols builds ./cmd/keylatchd for macOS with the given tags and returns
// the symbol table of the result.
func daemonSymbols(t *testing.T, tags string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	bin := filepath.Join(t.TempDir(), "keylatchd")
	build := exec.Command("go", "build", "-tags", tags, "-o", bin, "./cmd/keylatchd")
	build.Dir = root
	build.Env = append(build.Environ(), "CGO_ENABLED=0", "GOOS=darwin", "GOARCH=arm64")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build -tags %s: %s", tags, out)

	nm := exec.Command("go", "tool", "nm", bin)
	nm.Dir = root
	syms, err := nm.Output()
	require.NoError(t, err)
	return string(syms)
}

// The test presence build accepts a grant that authenticated no one, so a
// release binary must not contain it.
func TestReleaseDaemonHasNoTestPresence(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-builds three binaries")
	}
	if runtime.GOOS == "windows" {
		t.Skip("The check cross-builds macOS binaries and reads their symbols; it runs on Linux and macOS hosts.")
	}
	const symbol = "keylatch/internal/brokerd.testPresenceGrant"

	// The control build proves the search can see the symbol when it is there.
	require.True(t, strings.Contains(daemonSymbols(t, "keylatch_ci_presence"), symbol), "a test presence build should contain %s", symbol)

	// The symbol sits in a file that exists only under the keylatch_ci_presence
	// tag, so neither the tags a release is built with nor a build with no tags
	// at all may bring it in.
	require.False(t, strings.Contains(daemonSymbols(t, "production,release"), symbol), "a release binary must not contain %s", symbol)
	require.False(t, strings.Contains(daemonSymbols(t, ""), symbol), "a build with no tags must not contain %s", symbol)
}
