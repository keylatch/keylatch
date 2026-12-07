package contained

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// The helper holds the capabilities to switch accounts and nothing else, and
// refuses to serve when it was not given them.
func TestSetidOnlyKeepsTheTwoCapabilitiesAndNoOthers(t *testing.T) {
	all := uint32(1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID | 1<<unix.CAP_CHOWN | 1<<unix.CAP_KILL)
	data := [2]unix.CapUserData{{Permitted: all, Effective: 1 << unix.CAP_SETGID, Inheritable: all}, {Permitted: 1, Effective: 1}}
	assert.NoError(t, setidOnly(&data))
	assert.Equal(t, uint32(setidCaps), data[0].Effective, "both are effective, as they were not")
	assert.Equal(t, uint32(setidCaps), data[0].Permitted)
	assert.Zero(t, data[0].Inheritable)
	assert.Equal(t, unix.CapUserData{}, data[1])

	missing := [2]unix.CapUserData{{Permitted: 1 << unix.CAP_SETGID, Effective: 1 << unix.CAP_SETGID}}
	err := setidOnly(&missing)
	assert.ErrorContains(t, err, "CAP_SETUID and CAP_SETGID")
}

// A helper that was not given the capabilities to switch accounts refuses to
// serve, saying so, and one that holds them keeps only those.
func TestPrepareHelperRefusesWithoutTheCapabilities(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a process with root's capabilities would be reduced by this call")
	}
	assert.ErrorContains(t, prepareHelper(), "CAP_SETUID and CAP_SETGID")
}

func TestProcessFactsNameWhatLimitsTheProcess(t *testing.T) {
	facts := processFacts()
	for _, want := range []string{"Uid:", "CapEff:", "CapBnd:", "NoNewPrivs:", "Seccomp:"} {
		assert.Contains(t, facts, want)
	}
	assert.Equal(t, os.TempDir(), helperRunRoot())
}
