package brokerd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stepRunner answers each command with what a test scripts and records them.
type stepRunner struct {
	mu    sync.Mutex
	calls []string
	reply func(line string) ([]byte, error)
}

func (r *stepRunner) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	r.mu.Lock()
	r.calls = append(r.calls, line)
	r.mu.Unlock()
	if r.reply == nil {
		return nil, nil
	}
	return r.reply(line)
}

func (r *stepRunner) index(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func fastUnload(t *testing.T) {
	t.Helper()
	poll, limit := unloadPoll, unloadLimit
	unloadPoll, unloadLimit = time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { unloadPoll, unloadLimit = poll, limit })
}

// The steps unload every job, wait for that to finish, and only then remove the
// files and sockets the jobs hold.
func TestMacUninstallStepsUnloadThenWaitThenRemove(t *testing.T) {
	steps := MacUninstallSteps()
	pos := func(match func(MacStep) bool) int {
		for i, s := range steps {
			if match(s) {
				return i
			}
		}
		t.Fatal("a step is missing")
		return -1
	}
	wait := pos(func(s MacStep) bool { return s.Do != nil && strings.Contains(s.What, "unloaded") })
	for _, label := range macJobLabels {
		boot := pos(func(s MacStep) bool { return strings.HasSuffix(strings.Join(s.Argv, " "), "bootout system/"+label) })
		assert.Less(t, boot, wait, "%s is unloaded before the wait", label)
		assert.True(t, steps[boot].Tolerant, "a job that is not loaded does not stop the uninstall")
	}
	rm := pos(func(s MacStep) bool { return len(s.Argv) > 1 && s.Argv[0] == macRm })
	assert.Greater(t, rm, wait, "files and sockets are removed after the wait")
	assert.Equal(t, []string{macRm, "-f", "/" + macDaemonPlist, "/" + macAuthzPlist, "/" + macSandboxPlist, macBrokerSocket, MacAuthzSocket, macSandboxSocket, "/" + macBrokerLog}, steps[rm].Argv)
	services := pos(func(s MacStep) bool { return s.Do != nil && strings.Contains(s.What, "services") })
	assert.Greater(t, services, wait)
}

// A root process resolves a bare program name through the PATH of whoever ran
// sudo, and no step runs a shell.
func TestMacUninstallStepsRunProgramsByAbsolutePathAndNoShell(t *testing.T) {
	for _, s := range MacUninstallSteps() {
		if s.Do != nil {
			assert.Empty(t, s.Argv)
			assert.NotEmpty(t, s.What)
			continue
		}
		require.NotEmpty(t, s.Argv)
		assert.True(t, path.IsAbs(s.Argv[0]), "%v", s.Argv)
		assert.NotContains(t, []string{"sh", "bash", "zsh", "csh"}, filepath.Base(s.Argv[0]), "%v", s.Argv)
	}
}

func TestMacStepDescribesItselfToPaste(t *testing.T) {
	assert.Equal(t, "/bin/rm -f /a/b", MacStep{Argv: []string{"/bin/rm", "-f", "/a/b"}}.Describe())
	assert.Equal(t, `/bin/rm 'a b' 'it'\''s'`, MacStep{Argv: []string{"/bin/rm", "a b", "it's"}}.Describe())
	assert.Equal(t, "do it", MacStep{What: "do it", Do: nil}.Describe())
}

func TestWaitUnloadedReturnsOnceEveryJobIsGone(t *testing.T) {
	fastUnload(t)
	prints := 0
	run := &stepRunner{reply: func(line string) ([]byte, error) {
		if strings.HasPrefix(line, macLaunchctl+" print system/"+MacBrokerLabel) {
			prints++
			if prints < 3 {
				return nil, nil // still loaded
			}
		}
		return nil, errors.New("could not find service")
	}}
	require.NoError(t, WaitUnloaded(context.Background(), run))
	assert.GreaterOrEqual(t, prints, 3, "it polled until the job was gone")
}

// A job that never goes stops the uninstall before files are removed from under it.
func TestWaitUnloadedFailsWhenAJobStaysLoaded(t *testing.T) {
	fastUnload(t)
	run := &stepRunner{}
	err := WaitUnloaded(context.Background(), run)
	require.Error(t, err)
	assert.Contains(t, err.Error(), MacBrokerLabel)
	assert.Contains(t, err.Error(), "still has")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	unloadLimit = time.Hour
	assert.ErrorIs(t, WaitUnloaded(ctx, run), context.Canceled)
}

// What follows a wait that failed does not run: a removal is not made from under
// a job that is still loaded.
func TestNothingIsRemovedWhenTheWaitFails(t *testing.T) {
	fastUnload(t)
	run := &stepRunner{} // every job reports itself loaded, and stays so
	var stopped error
	for _, s := range MacUninstallSteps() {
		if err := s.Run(context.Background(), run, new(bytes.Buffer)); err != nil && !s.Tolerant {
			stopped = err
			break
		}
	}
	require.Error(t, stopped)
	assert.Contains(t, stopped.Error(), "still has")
	assert.Equal(t, -1, run.index(macRm), "nothing was handed to rm")
	assert.Equal(t, -1, run.index(macDscl), "and no account was touched")
}

func serviceHost(t *testing.T, accounts string) (*stepRunner, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, macLaunchDaemonsDir)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	for _, name := range []string{"one", "two"} {
		require.NoError(t, os.WriteFile(macServicePlistPath(root, name), []byte("plist"), 0o644))
	}
	loaded := map[string]bool{MacServiceLabel("one"): true}
	run := &stepRunner{}
	run.reply = func(line string) ([]byte, error) {
		switch {
		case line == macDscl+" . -list /Users":
			return []byte(accounts), nil
		case strings.HasPrefix(line, macLaunchctl+" print system/"):
			if loaded[strings.TrimPrefix(line, macLaunchctl+" print system/")] {
				return nil, nil
			}
			return nil, errors.New("not loaded")
		case strings.HasPrefix(line, macLaunchctl+" bootout system/"):
			delete(loaded, strings.TrimPrefix(line, macLaunchctl+" bootout system/"))
			return nil, nil
		}
		return nil, nil
	}
	return run, root
}

func TestRemoveMacServicesRemovesTheJobPlistAndAccountOfEachService(t *testing.T) {
	fastUnload(t)
	run, root := serviceHost(t, "root\nalice\n_kl_svc_one\n_kl_svc_two\n")
	var out bytes.Buffer
	require.NoError(t, RemoveMacServices(context.Background(), run, root, &out))
	for _, name := range []string{"one", "two"} {
		_, err := os.Stat(macServicePlistPath(root, name))
		assert.ErrorIs(t, err, os.ErrNotExist, "the property list of %s is removed", name)
		assert.GreaterOrEqual(t, run.index(macDscl+" . -delete /Users/_kl_svc_"+name), 0)
		assert.GreaterOrEqual(t, run.index(macDscl+" . -delete /Groups/_kl_svc_"+name), 0)
	}
	// The loaded job is unloaded, and waited for, before its property list goes.
	boot := run.index(macLaunchctl + " bootout system/" + MacServiceLabel("one"))
	require.GreaterOrEqual(t, boot, 0)
	assert.Equal(t, -1, run.index(macLaunchctl+" bootout system/"+MacServiceLabel("two")), "a job that is not loaded is not unloaded")
	assert.Equal(t, -1, run.index(macDscl+" . -delete /Users/alice"), "an account that is not a service's is left alone")
	assert.Empty(t, out.String())
}

// Only the accounts the CLI would have made are removed: a name that happens to
// start with the prefix, with a glob, a space or a path in it, is not.
func TestRemoveMacServicesLeavesNamesThatAreNotServicesAlone(t *testing.T) {
	fastUnload(t)
	odd := []string{"_kl_svc_", "_kl_svc_*", "_kl_svc_A", "_kl_svc_a b", "_kl_svc_a/../b", "_kl_svc_0abc", "_kl_svc_" + strings.Repeat("a", 24)}
	run, root := serviceHost(t, "_kl_svc_one\n"+strings.Join(odd, "\n")+"\n")
	var out bytes.Buffer
	require.NoError(t, RemoveMacServices(context.Background(), run, root, &out))
	assert.GreaterOrEqual(t, run.index(macDscl+" . -delete /Users/_kl_svc_one"), 0)
	assert.Equal(t, 1, strings.Count(strings.Join(run.calls, "\n"), "-delete /Users/"), "only the service's account was deleted: %v", run.calls)
	assert.Contains(t, out.String(), "leaving ")
	_, err := os.Stat(macServicePlistPath(root, "two"))
	assert.NoError(t, err, "a property list that no listed account names is not touched")
}

// A failure is not swallowed: it is returned, with the others.
func TestRemoveMacServicesFailsOnAnyError(t *testing.T) {
	fastUnload(t)
	run, root := serviceHost(t, "_kl_svc_one\n_kl_svc_two\n")
	inner := run.reply
	run.reply = func(line string) ([]byte, error) {
		if strings.HasPrefix(line, macDscl+" . -delete /Users/_kl_svc_two") {
			return nil, errors.New("eDSPermissionError")
		}
		return inner(line)
	}
	err := RemoveMacServices(context.Background(), run, root, new(bytes.Buffer))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "_kl_svc_two")
	_, statErr := os.Stat(macServicePlistPath(root, "one"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the others were still removed")

	failing := &stepRunner{reply: func(string) ([]byte, error) { return nil, errors.New("dscl failed") }}
	assert.ErrorContains(t, RemoveMacServices(context.Background(), failing, root, new(bytes.Buffer)), "list the accounts")
}

func TestRemoveMacServicesFailsWhenAJobWillNotUnload(t *testing.T) {
	fastUnload(t)
	run, root := serviceHost(t, "_kl_svc_one\n")
	inner := run.reply
	run.reply = func(line string) ([]byte, error) {
		if strings.HasPrefix(line, macLaunchctl+" bootout") {
			return nil, nil // accepted, but the job stays loaded
		}
		return inner(line)
	}
	err := RemoveMacServices(context.Background(), run, root, new(bytes.Buffer))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "still has")
}

func TestRestartMacSandboxHelperOnlyWhenItIsRunning(t *testing.T) {
	for name, tc := range map[string]struct {
		state   string
		err     error
		kicked  bool
		message string
	}{
		"running":    {"state = running\n", nil, true, "restarting"},
		"idle":       {"state = not running\n", nil, false, "not running"},
		"not loaded": {"", errors.New("no such job"), false, "not running"},
	} {
		t.Run(name, func(t *testing.T) {
			run := &stepRunner{reply: func(line string) ([]byte, error) {
				if strings.HasPrefix(line, macLaunchctl+" print") {
					return []byte(tc.state), tc.err
				}
				return nil, nil
			}}
			var out bytes.Buffer
			require.NoError(t, RestartMacSandboxHelper(context.Background(), run, &out))
			assert.Equal(t, tc.kicked, run.index(macLaunchctl+" kickstart -k system/"+MacSandboxLabel) >= 0)
			assert.Contains(t, out.String(), tc.message)
		})
	}
}

// `dscl . -list /Users` prints one name to a line, the system's own accounts among
// them, and the names the enrolment tests and CI use are services.
func TestRemoveMacServicesReadsTheListingDsclPrints(t *testing.T) {
	fastUnload(t)
	listing := "_amavisd\n_appleevents\n_keylatch\n_kl_svc_klsvcmaca\n_kl_svc_klsvcmacb\n_kl_svc_klsvcmacc\n_kl_svc_klsvcmacd\n_spotlight\nroot\nrunner\n"
	run, root := serviceHost(t, listing)
	for _, name := range []string{"klsvcmaca", "klsvcmacb", "klsvcmacc", "klsvcmacd"} {
		require.NoError(t, os.WriteFile(macServicePlistPath(root, name), []byte("plist"), 0o644))
	}
	var out bytes.Buffer
	require.NoError(t, RemoveMacServices(context.Background(), run, root, &out))
	for _, name := range []string{"klsvcmaca", "klsvcmacb", "klsvcmacc", "klsvcmacd"} {
		assert.GreaterOrEqual(t, run.index(macDscl+" . -delete /Users/_kl_svc_"+name), 0, "the account of %s is deleted", name)
		_, err := os.Stat(macServicePlistPath(root, name))
		assert.ErrorIs(t, err, os.ErrNotExist, "and its property list")
	}
	assert.Equal(t, -1, run.index(macDscl+" . -delete /Users/_keylatch"), "the broker's own account is not a service's")
	assert.Empty(t, out.String(), "nothing that is a service was skipped")
}

// What is skipped is said, by name.
func TestRemoveMacServicesSaysWhatItSkips(t *testing.T) {
	fastUnload(t)
	run, root := serviceHost(t, "_kl_svc_one\n_kl_svc_Bad\n_kl_svc_has space\n")
	var out bytes.Buffer
	require.NoError(t, RemoveMacServices(context.Background(), run, root, &out))
	assert.Contains(t, out.String(), `"_kl_svc_Bad"`)
	assert.Contains(t, out.String(), `"_kl_svc_has space"`)
	t.Log(out.String())
}
