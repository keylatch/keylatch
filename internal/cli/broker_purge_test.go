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
	left      []brokerd.Leftover
	leftErr   error
	on        bool
	daemon    string
	daemonErr error
	purge     brokerd.PurgeResult
	purgeErr  error
	purged    int
}

func (f *fakeSystemBroker) Leftovers(context.Context) ([]brokerd.Leftover, error) {
	return f.left, f.leftErr
}
func (f *fakeSystemBroker) Installed(context.Context) (bool, error) { return f.on, nil }
func (f *fakeSystemBroker) DaemonPath(context.Context) (string, error) {
	return f.daemon, f.daemonErr
}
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
	assert.Contains(t, out, "a scan finds nothing of the broker left")
}

func TestPurgeSaysWhenItKeptSomething(t *testing.T) {
	setElevated(t, true)
	h := &fakeSystemBroker{purge: brokerd.PurgeResult{Items: []brokerd.PurgeItem{
		{Kind: "polkit policy", Name: "/usr/share/polkit-1/actions/dev.keylatch.policy", Status: brokerd.PurgeKept},
		{Kind: "account", Name: "keylatch", Status: brokerd.PurgeRemoved},
	}}}
	useSystemBroker(t, h)
	out, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge")
	require.NoError(t, err)
	assert.Contains(t, out, "1 kept")
	assert.NotContains(t, out, "nothing of the broker left")
}

func useAISession(t *testing.T, ai bool) {
	t.Helper()
	prev := setupBrokerHost.llmSession
	setupBrokerHost.llmSession = func() bool { return ai }
	t.Cleanup(func() { setupBrokerHost.llmSession = prev })
}

func TestPurgeYesSkipsThePrompt(t *testing.T) {
	setElevated(t, true)
	useAISession(t, false)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	_, errOut, err := caRun(t, strings.NewReader(""), "broker", "uninstall", "--purge", "--yes")
	require.NoError(t, err)
	assert.Equal(t, 1, h.purged)
	assert.NotContains(t, errOut, "[y/N]")
}

func TestPurgeYesIsRefusedInAnAISession(t *testing.T) {
	setElevated(t, true)
	useAISession(t, true)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	_, _, err := caRun(t, strings.NewReader("y\n"), "broker", "uninstall", "--purge", "--yes")
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	assert.Contains(t, err.Error(), "AI session")
	assert.Zero(t, h.purged)
}

func TestPurgeYesStillNeedsRootAndRefusesExport(t *testing.T) {
	useAISession(t, false)
	h := &fakeSystemBroker{}
	useSystemBroker(t, h)
	setElevated(t, false)
	_, _, err := caRun(t, nil, "broker", "uninstall", "--purge", "--yes")
	require.Error(t, err)
	assert.Equal(t, exitcode.SecurityBlock, caExitCode(err))
	setElevated(t, true)
	_, _, err = caRun(t, nil, "broker", "uninstall", "--purge", "--yes", "--export")
	require.Error(t, err)
	assert.Zero(t, h.purged)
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
	useSystemBroker(t, &fakeSystemBroker{on: true, leftErr: errors.New("dscl failed")})
	_, _, err := caRun(t, nil, "broker", "upgrade")
	require.Error(t, err)
}

func TestUpgradeDoesNotInstallABrokerThatIsNotThere(t *testing.T) {
	setElevated(t, true)
	useSystemBroker(t, &fakeSystemBroker{left: []brokerd.Leftover{{Kind: "state", Name: "/var/lib/keylatch"}}, leftErr: errors.New("reg failed")})
	_, _, err := caRun(t, nil, "broker", "upgrade")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is not installed")
}

func useProbe(t *testing.T, answers ...func() (brokerDaemonStatus, error)) *int {
	t.Helper()
	prev, prevWait, prevPoll, prevT := brokerProbe, upgradeWait, upgradePoll, upgradeProbeTimeout
	prevNow, prevSleep := upgradeNow, upgradeSleep
	// A clock that moves only when the wait sleeps: the number of probes the
	// wait makes depends on the wait and poll settings, not on timer speed.
	upgradeWait, upgradePoll = 50*time.Millisecond, time.Millisecond
	clock := time.Unix(0, 0)
	upgradeNow = func() time.Time { return clock }
	upgradeSleep = func(_ context.Context, d time.Duration) error { clock = clock.Add(d); return nil }
	t.Cleanup(func() {
		brokerProbe, upgradeWait, upgradePoll, upgradeProbeTimeout = prev, prevWait, prevPoll, prevT
		upgradeNow, upgradeSleep = prevNow, prevSleep
	})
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
	assert.Contains(t, out.String(), "as your own account")
}

func TestUpgradeChecksTheProgramTheServiceRuns(t *testing.T) {
	prevRun, prevVer := runVersion, version.Version
	version.Version = "0.1.2"
	t.Cleanup(func() { runVersion, version.Version = prevRun, prevVer })
	var ran string
	runVersion = func(_ context.Context, program string) (string, error) {
		ran = program
		return "keylatchd version 0.1.2\n", nil
	}
	var out bytes.Buffer
	require.NoError(t, checkInstalledProgram(context.Background(), &fakeSystemBroker{daemon: "/opt/kl/keylatchd"}, &out))
	assert.Equal(t, "/opt/kl/keylatchd", ran, "the program of the service, not the one next to the CLI")
	assert.Contains(t, out.String(), "matches this CLI")

	runVersion = func(context.Context, string) (string, error) { return "keylatchd version 0.1.0\n", nil }
	err := checkInstalledProgram(context.Background(), &fakeSystemBroker{daemon: "/opt/kl/keylatchd"}, io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `reports "keylatchd version 0.1.0" but this CLI is 0.1.2`)

	runVersion = func(context.Context, string) (string, error) { return "", errors.New("exec format error") }
	require.Error(t, checkInstalledProgram(context.Background(), &fakeSystemBroker{daemon: "/x"}, io.Discard))
	require.Error(t, checkInstalledProgram(context.Background(), &fakeSystemBroker{daemonErr: errors.New("no ExecStart")}, io.Discard))
}

func TestUpgradeProgramCheckHasATimeout(t *testing.T) {
	prevRun, prevT := runVersion, upgradeProbeTimeout
	upgradeProbeTimeout = 10 * time.Millisecond
	t.Cleanup(func() { runVersion, upgradeProbeTimeout = prevRun, prevT })
	runVersion = func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	err := checkInstalledProgram(context.Background(), &fakeSystemBroker{daemon: "/x"}, io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "deadline exceeded")
}

func TestUpgradeSkewFromTheProbeFailsAtOnce(t *testing.T) {
	prev := version.Version
	version.Version = "0.1.2"
	t.Cleanup(func() { version.Version = prev })
	n := useProbe(t, reply(brokerDaemonStatus{Mode: "broker", Skew: true, Error: "the system broker is 0.1.0 and this CLI is 0.1.2"}))
	upgradeWait = time.Hour
	err := waitBrokerVersion(context.Background(), io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the system broker is 0.1.0")
	assert.Equal(t, 1, *n, "one question, no waiting for a better answer")
}

func TestUpgradeProbeHasATimeout(t *testing.T) {
	useProbe(t, func() (brokerDaemonStatus, error) { return brokerDaemonStatus{}, nil })
	upgradeProbeTimeout = 5 * time.Millisecond
	brokerProbe = func(ctx context.Context) (brokerDaemonStatus, error) {
		<-ctx.Done()
		return brokerDaemonStatus{}, ctx.Err()
	}
	err := waitBrokerVersion(context.Background(), io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "deadline exceeded")
}
