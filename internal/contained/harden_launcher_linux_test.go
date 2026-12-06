package contained

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A process that has called denyDebugging is not dumpable, which is what keeps a
// process of the same user from attaching to it or reading its memory.
func TestDenyDebuggingMakesTheProcessUndumpable(t *testing.T) {
	if os.Getenv("KEYLATCH_TEST_DUMPABLE") == "1" {
		before, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err := denyDebugging(); err != nil {
			os.Stdout.WriteString("error " + err.Error())
			return
		}
		after, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		os.Stdout.WriteString("before=" + string(rune('0'+before)) + " after=" + string(rune('0'+after)))
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDenyDebuggingMakesTheProcessUndumpable$")
	cmd.Env = append(os.Environ(), "KEYLATCH_TEST_DUMPABLE=1")
	out, err := cmd.Output()
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(out), "before=1 after=0"), "the process was dumpable and is not: %q", out)
}

// What denyDebugging asks of the system, and what it says when the system says no.
func TestDenyDebuggingAsksToClearTheDumpableFlagAndReportsARefusal(t *testing.T) {
	old := prctl
	t.Cleanup(func() { prctl = old })
	var option, value uintptr
	prctl = func(opt int, a2, _, _, _ uintptr) error { option, value = uintptr(opt), a2; return nil }
	require.NoError(t, denyDebugging())
	assert.Equal(t, uintptr(unix.PR_SET_DUMPABLE), option)
	assert.Zero(t, value)

	prctl = func(int, uintptr, uintptr, uintptr, uintptr) error { return unix.EPERM }
	assert.ErrorContains(t, denyDebugging(), "undumpable")
}
