package release_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// daemonSymbols builds ./cmd/keylatchd for goos with the given tags and returns
// the symbol table of the result.
func daemonSymbols(t *testing.T, goos, tags string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	bin := filepath.Join(t.TempDir(), "keylatchd")
	build := exec.Command("go", "build", "-tags", tags, "-o", bin, "./cmd/keylatchd")
	build.Dir = root
	build.Env = append(build.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH=arm64")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build -tags %s: %s", tags, out)

	nm := exec.Command("go", "tool", "nm", bin)
	nm.Dir = root
	syms, err := nm.Output()
	require.NoError(t, err)
	return string(syms)
}

// The test presence build answers presence without a person: on macOS it
// accepts a grant that authenticated no one, on Windows the prompt program
// reads its answer from a file. A release binary must contain neither.
func TestReleaseDaemonHasNoTestPresence(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-builds six binaries")
	}
	if runtime.GOOS == "windows" {
		t.Skip("The check cross-builds macOS and Windows binaries and reads their symbols; it runs on Linux and macOS hosts.")
	}
	for goos, symbol := range map[string]string{
		"darwin":  "keylatch/internal/brokerd.testPresenceGrant",
		"windows": "keylatch/internal/winprompt.testPresenceAnswer",
	} {
		t.Run(goos, func(t *testing.T) {
			// The control build proves the search can see the symbol when it is there.
			require.True(t, strings.Contains(daemonSymbols(t, goos, "keylatch_ci_presence"), symbol), "a test presence build should contain %s", symbol)

			// The symbol sits in a file that exists only under the
			// keylatch_ci_presence tag, so neither the tags a release is built
			// with nor a build with no tags at all may bring it in.
			require.False(t, strings.Contains(daemonSymbols(t, goos, "production,release"), symbol), "a release binary must not contain %s", symbol)
			require.False(t, strings.Contains(daemonSymbols(t, goos, ""), symbol), "a build with no tags must not contain %s", symbol)
		})
	}
}

// buildCommand builds ./cmd/<command> for goos with the given tags and returns
// the binary.
func buildCommand(t *testing.T, command, goos, tags string) []byte {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), command)
	build := exec.Command("go", "build", "-tags", tags, "-o", bin, "./cmd/"+command)
	build.Dir = root
	build.Env = append(build.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH=arm64")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "go build %s -tags %s: %s", command, tags, out)
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	return raw
}

// The broker CI's test upstream build points a contained run's egress at a
// server the test names. Neither release binary, the daemon or the command line,
// may contain it, on any platform. The
// build carries the name of the file it reads, which no other build has.
func TestReleaseBinariesHaveNoTestUpstream(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-builds twelve binaries")
	}
	if runtime.GOOS == "windows" {
		t.Skip("The check cross-builds binaries and reads them; it runs on Linux and macOS hosts.")
	}
	marker := []byte("keylatch-ci-upstream")
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, command := range []string{"keylatchd", "keylatch"} {
			t.Run(goos+"/"+command, func(t *testing.T) {
				// The control build proves the search can see the marker when it is there.
				// Only the daemon links the code that reads the file; the command line
				// is checked for the absence all the same, as the release scan does.
				if command == "keylatchd" {
					require.True(t, bytes.Contains(buildCommand(t, command, goos, "keylatch_ci_upstream"), marker), "a test upstream build should contain %s", marker)
				}
				for _, tags := range []string{"production,release", ""} {
					require.False(t, bytes.Contains(buildCommand(t, command, goos, tags), marker), "a build with tags %q must not contain %s", tags, marker)
				}
			})
		}
	}
}
