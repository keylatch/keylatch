package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/version"
)

type fakeSystemBroker struct {
	left     []brokerd.Leftover
	purge    brokerd.PurgeResult
	purgeErr error
	purged   int
}

func (f *fakeSystemBroker) Leftovers(context.Context) ([]brokerd.Leftover, error) { return f.left, nil }
func (f *fakeSystemBroker) Purge(context.Context) (brokerd.PurgeResult, error) {
	f.purged++
	return f.purge, f.purgeErr
}

func useSystemBroker(t *testing.T, h *fakeSystemBroker) {
	t.Helper()
	prev := systemBroker
	systemBroker = func(io.Writer) (brokerHost, error) { return h, nil }
	t.Cleanup(func() { systemBroker = prev })
}

func TestPurgeAsksAndThenRemoves(t *testing.T) {
	setElevated(t, true)
	h := &fakeSystemBroker{purge: brokerd.PurgeResult{Items: []brokerd.PurgeItem{
		{Kind: "account", Name: "keylatch", Status: brokerd.PurgeRemoved},
		{Kind: "state", Name: "/var/lib/keylatch", Status: brokerd.PurgeMissing},
	}}}
	useSystemBroker(t, h)

	out, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge")
	require.NoError(t, err)
	assert.Equal(t, 1, h.purged)
	assert.Contains(t, out, "--purge removes")
	assert.Contains(t, out, "1 removed, 1 already gone")
}

func TestPurgeRefusesWithoutAnAnswerOrATerminal(t *testing.T) {
	setElevated(t, true)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)

	for name, in := range map[string]io.Reader{
		"no":        strings.NewReader("n\n"),
		"empty":     strings.NewReader(""),
		"not a tty": caStdinFile(t, "y\n"),
	} {
		_, _, err := caRun(t, in, "broker", "uninstall", "--purge")
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "nothing was removed", name)
	}
	assert.Zero(t, h.purged)
}

func TestPurgeNeedsRootBeforeItAsks(t *testing.T) {
	setElevated(t, false)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	out, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge")
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	assert.NotContains(t, out, "--purge removes", "nothing is offered to a caller that may not do it")
	assert.Zero(t, h.purged)
}

func TestPurgeCannotBeCombinedWithExport(t *testing.T) {
	setElevated(t, true)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	_, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge", "--export")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--export needs your own account")
	assert.Zero(t, h.purged)
}

func TestPurgeFailsWhenTheScanFindsSomething(t *testing.T) {
	setElevated(t, true)
	h := &fakeSystemBroker{purgeErr: errors.Join(brokerd.ErrLeftovers, errors.New("account keylatch"))}
	useSystemBroker(t, h)
	_, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge")
	require.ErrorIs(t, err, brokerd.ErrLeftovers)
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
}

func TestUninstallWithoutPurgeKeepsItsSteps(t *testing.T) {
	setElevated(t, false)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	out, _, err := caRun(t, nil, "broker", "uninstall")
	require.Error(t, err)
	assert.Contains(t, out, "this needs")
	assert.Zero(t, h.purged)
}

func TestUpgradeIsALocalCommandThatNeverUsesTheBrokerSocket(t *testing.T) {
	for _, args := range [][]string{{"upgrade"}, {"uninstall", "--purge"}, {"uninstall"}} {
		assert.Equal(t, control.RouteLocal, control.RouteOf("broker", args), "broker %v is not sent to the broker", args)
	}

	// The install step fails here (this process is not root), after the check
	// that the broker is on the host and before any restart: neither the
	// broker's socket nor the version probe is touched.
	prevInst, prevDial, prevProbe, prevEuid := brokerInstalled, dialBroker, brokerProbe, brokerEuid
	t.Cleanup(func() { brokerInstalled, dialBroker, brokerProbe, brokerEuid = prevInst, prevDial, prevProbe, prevEuid })
	brokerEuid = func() int { return 1000 }
	brokerInstalled = func(llmcontext.Lookup) bool {
		t.Fatal("upgrade asked whether the broker's socket exists")
		return false
	}
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { t.Fatal("upgrade dialled the broker"); return nil, nil }
	brokerProbe = func(context.Context) (brokerDaemonStatus, error) {
		t.Fatal("upgrade probed before restarting")
		return brokerDaemonStatus{}, nil
	}
	setElevated(t, true)
	useSystemBroker(t, &fakeSystemBroker{left: []brokerd.Leftover{{Kind: "service", Name: "keylatchd.socket"}}})
	_, _, err := caRun(t, nil, "broker", "upgrade")
	require.Error(t, err)
}

func TestUpgradeDoesNotInstallABrokerThatIsNotThere(t *testing.T) {
	setElevated(t, true)
	useSystemBroker(t, &fakeSystemBroker{left: []brokerd.Leftover{{Kind: "state", Name: "/var/lib/keylatch"}}})
	_, _, err := caRun(t, nil, "broker", "upgrade")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not installed")
}

func useProbe(t *testing.T, answers ...func() (brokerDaemonStatus, error)) *int {
	t.Helper()
	prev, prevWait, prevPoll := brokerProbe, upgradeWait, upgradePoll
	upgradeWait, upgradePoll = 50*time.Millisecond, time.Millisecond
	t.Cleanup(func() { brokerProbe, upgradeWait, upgradePoll = prev, prevWait, prevPoll })
	n := 0
	brokerProbe = func(context.Context) (brokerDaemonStatus, error) {
		i := min(n, len(answers)-1)
		n++
		return answers[i]()
	}
	return &n
}

func reply(st brokerDaemonStatus) func() (brokerDaemonStatus, error) {
	return func() (brokerDaemonStatus, error) { return st, nil }
}

func TestUpgradeWaitsForTheNewBrokerAndChecksItsVersion(t *testing.T) {
	prev := version.Version
	version.Version = "0.1.2"
	t.Cleanup(func() { version.Version = prev })

	down := reply(brokerDaemonStatus{Mode: "broker", Error: "the daemon did not answer a status request"})
	up := reply(brokerDaemonStatus{Mode: "broker", Reachable: true, Version: "0.1.2"})
	n := useProbe(t, down, down, up)
	var out bytes.Buffer
	require.NoError(t, waitBrokerVersion(context.Background(), &out))
	assert.Equal(t, 3, *n)
	assert.Contains(t, out.String(), "answers as 0.1.2, which matches")
}

func TestUpgradeFailsWhenTheBrokerStillRunsTheOldVersion(t *testing.T) {
	prev := version.Version
	version.Version = "0.1.2"
	t.Cleanup(func() { version.Version = prev })
	useProbe(t, reply(brokerDaemonStatus{Reachable: true, Version: "0.1.0"}))
	err := waitBrokerVersion(context.Background(), io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "answers as 0.1.0 but this CLI is 0.1.2")
	assert.Equal(t, exitcode.OperationFailed, caExitCode(err))
}

func TestUpgradeReportsABrokerThatNeverAnswers(t *testing.T) {
	prev := version.Version
	version.Version = "0.1.2"
	t.Cleanup(func() { version.Version = prev })
	skew := (&brokerapi.SkewError{Skew: brokerapi.Skew{ServerVersion: "0.1.0", ClientVersion: "0.1.2"}}).Error()
	useProbe(t, reply(brokerDaemonStatus{Mode: "broker", Error: skew}))
	err := waitBrokerVersion(context.Background(), io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not answer as 0.1.2")
	assert.Contains(t, err.Error(), "0.1.0")
}

func TestUpgradeFromARootShellSaysHowToCheck(t *testing.T) {
	useProbe(t, func() (brokerDaemonStatus, error) { return brokerDaemonStatus{}, errProbeAsRoot })
	var out bytes.Buffer
	require.NoError(t, waitBrokerVersion(context.Background(), &out))
	assert.Contains(t, out.String(), "run 'keylatch broker status' as your own account")
}
