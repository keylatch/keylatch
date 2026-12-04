//go:build darwin || linux

package contained

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubChild is a run that ends when it is told to, or killed.
type stubChild struct {
	mu       sync.Mutex
	signals  []int
	done     chan struct{}
	once     sync.Once
	exit     int
	waitErr  error
	killed   bool
	onFinish func()
}

func newStubChild(exit int) *stubChild { return &stubChild{done: make(chan struct{}), exit: exit} }

func (c *stubChild) finish() { c.once.Do(func() { close(c.done) }) }

func (*stubChild) Stdin() io.WriteCloser       { return nil }
func (*stubChild) Stdout() io.Reader           { return nil }
func (*stubChild) Stderr() io.Reader           { return nil }
func (*stubChild) Resize(uint16, uint16) error { return nil }
func (c *stubChild) Signal(sig int) error {
	c.mu.Lock()
	c.signals = append(c.signals, sig)
	c.mu.Unlock()
	c.finish()
	return nil
}
func (c *stubChild) Kill() {
	c.mu.Lock()
	c.killed = true
	c.mu.Unlock()
	c.finish()
}
func (c *stubChild) Wait() (int, error) {
	<-c.done
	if c.onFinish != nil {
		c.onFinish()
	}
	return c.exit, c.waitErr
}

// launcherWorld is a launcher on one end of a socket pair and the helper's side
// of the protocol on the other.
type launcherWorld struct {
	t      *testing.T
	helper *net.UnixConn
	exit   chan int
	stderr *safeBuffer
}

type safeBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func startLauncher(t *testing.T, steps launcherSteps) *launcherWorld {
	t.Helper()
	mine, theirs := unixPair(t)
	w := &launcherWorld{t: t, helper: mine, exit: make(chan int, 1), stderr: &safeBuffer{}}
	go func() { w.exit <- serveLauncher(theirs, w.stderr, steps) }()
	return w
}

func (w *launcherWorld) send(v any) {
	w.t.Helper()
	require.NoError(w.t, writeFrame(w.helper, v, maxStartFrame))
}

func (w *launcherWorld) event() helperEvent {
	w.t.Helper()
	_ = w.helper.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ev helperEvent
	require.NoError(w.t, readFrame(w.helper, &ev, maxEventFrame))
	return ev
}

func (w *launcherWorld) status() int {
	w.t.Helper()
	select {
	case code := <-w.exit:
		return code
	case <-time.After(10 * time.Second):
		w.t.Fatal("the launcher did not end")
		return -1
	}
}

// happy are steps that accept every request and start the child they are given.
func happy(child *stubChild) launcherSteps {
	return launcherSteps{
		verify:   func(launchRequest) error { return nil },
		userSpec: func(lr launchRequest) (Spec, error) { return lr.Spec, nil },
		start:    func(Spec) (Child, error) { return child, nil },
		deny:     func() error { return nil },
	}
}

func launchIn(t *testing.T) launchRequest {
	t.Helper()
	return launchRequest{Spec: Spec{Argv: []string{"true"}, Project: t.TempDir()}, RunDir: filepath.Join(t.TempDir(), "run")}
}

func TestLauncherReportsTheExitOfARunAndRemovesItsDirectory(t *testing.T) {
	child := newStubChild(7)
	w := startLauncher(t, happy(child))
	lr := launchIn(t)
	w.send(lr)
	assert.True(t, w.event().Started)
	child.finish()
	ev := w.event()
	require.NotNil(t, ev.Exit)
	assert.Equal(t, 7, *ev.Exit)
	assert.Equal(t, 0, w.status())
	_, err := os.Stat(lr.RunDir)
	assert.ErrorIs(t, err, os.ErrNotExist, "the run's directory is removed with the run")
}

func TestLauncherForwardsASignalToTheRun(t *testing.T) {
	child := newStubChild(143)
	w := startLauncher(t, happy(child))
	w.send(launchIn(t))
	require.True(t, w.event().Started)
	w.send(helperControl{Signal: 15})
	ev := w.event()
	require.NotNil(t, ev.Exit)
	child.mu.Lock()
	defer child.mu.Unlock()
	assert.Equal(t, []int{15}, child.signals)
}

func TestLauncherEndsTheRunWhenTheHelperGoes(t *testing.T) {
	child := newStubChild(137)
	w := startLauncher(t, happy(child))
	w.send(launchIn(t))
	require.True(t, w.event().Started)
	_ = w.helper.Close()
	w.status()
	child.mu.Lock()
	defer child.mu.Unlock()
	assert.True(t, child.killed, "the run lives as long as the helper's connection")
}

// What the launcher says when it cannot start a run, for each of the ways it
// cannot.
func TestLauncherSaysWhyItCouldNotStart(t *testing.T) {
	lr := func(t *testing.T) launchRequest { return launchIn(t) }
	for name, tc := range map[string]struct {
		edit func(*launcherSteps, *launchRequest)
		want string
	}{
		"an account that is not who it was told": {func(s *launcherSteps, _ *launchRequest) {
			s.verify = func(launchRequest) error { return errors.New("the launcher runs as uid 0") }
		}, "runs as uid 0"},
		"a project it refuses": {func(s *launcherSteps, _ *launchRequest) {
			s.userSpec = func(launchRequest) (Spec, error) { return Spec{}, errors.New("not yours") }
		}, "not yours"},
		"a run directory that is there": {func(_ *launcherSteps, r *launchRequest) {
			r.RunDir = r.Spec.Project
		}, "the run's directory"},
		"a sandbox that will not start": {func(s *launcherSteps, _ *launchRequest) {
			s.start = func(Spec) (Child, error) { return nil, errors.New("no namespaces") }
		}, "no namespaces"},
	} {
		t.Run(name, func(t *testing.T) {
			steps := happy(newStubChild(0))
			req := lr(t)
			tc.edit(&steps, &req)
			w := startLauncher(t, steps)
			w.send(req)
			ev := w.event()
			assert.Contains(t, ev.Error, tc.want)
			assert.Equal(t, exitSetupFailed, w.status())
		})
	}
}

func TestLauncherRefusesARequestItCannotRead(t *testing.T) {
	w := startLauncher(t, happy(newStubChild(0)))
	_ = w.helper.Close()
	assert.Equal(t, exitSetupFailed, w.status())
	assert.Contains(t, w.stderr.String(), "keylatch sandbox launcher")
}

func TestLauncherReportsAWaitThatFailed(t *testing.T) {
	child := newStubChild(0)
	child.waitErr = errors.New("lost the process")
	w := startLauncher(t, happy(child))
	w.send(launchIn(t))
	require.True(t, w.event().Started)
	child.finish()
	assert.Contains(t, w.event().Error, "lost the process")
	assert.Equal(t, exitSetupFailed, w.status())
}

// The scan of the project: the plan arrives after the start, what the run wrote
// is reported with the exit, and a launcher that cannot say so ends without one.
func TestLauncherScansTheProjectWithThePlanItIsSentAfterTheStart(t *testing.T) {
	child := newStubChild(0)
	lr := launchIn(t)
	lr.ScanFollows = true
	child.onFinish = func() {
		_ = os.WriteFile(filepath.Join(lr.Spec.Project, "out.txt"), []byte("key: "+scanSecret), 0o600)
	}
	w := startLauncher(t, happy(child))
	w.send(lr)
	require.True(t, w.event().Started)
	w.send(helperControl{Scan: scanPlan(t)})
	child.finish()
	ev := w.event()
	require.NotNil(t, ev.Scan, "the report comes before the exit")
	assert.Empty(t, ev.Scan.Unavailable)
	var found bool
	for _, h := range ev.Scan.Hits {
		found = found || h.Path == "out.txt"
	}
	assert.True(t, found, "a candidate in the file the run wrote: %+v", ev.Scan.Hits)
	require.NotNil(t, w.event().Exit)
}

func TestLauncherSaysWhenThePlanNeverCameOrCouldNotBeHeldSafely(t *testing.T) {
	t.Run("no plan arrives", func(t *testing.T) {
		old := scanPlanWait
		scanPlanWait = 50 * time.Millisecond
		t.Cleanup(func() { scanPlanWait = old })
		child := newStubChild(0)
		lr := launchIn(t)
		lr.ScanFollows = true
		w := startLauncher(t, happy(child))
		w.send(lr)
		require.True(t, w.event().Started)
		child.finish()
		ev := w.event()
		require.NotNil(t, ev.Scan)
		assert.Contains(t, ev.Scan.Unavailable, "plan of the scan did not reach")
	})
	t.Run("the process cannot be made undebuggable", func(t *testing.T) {
		child := newStubChild(0)
		steps := happy(child)
		steps.deny = func() error { return errors.New("refused") }
		old := scanPlanWait
		scanPlanWait = 50 * time.Millisecond
		t.Cleanup(func() { scanPlanWait = old })
		lr := launchIn(t)
		lr.ScanFollows = true
		w := startLauncher(t, steps)
		w.send(lr)
		require.True(t, w.event().Started)
		w.send(helperControl{Scan: scanPlan(t)})
		child.finish()
		ev := w.event()
		require.NotNil(t, ev.Scan)
		assert.Contains(t, ev.Scan.Unavailable, "did not reach", "a plan is not read by a process that could be read")
	})
	t.Run("a project it could not record", func(t *testing.T) {
		child := newStubChild(0)
		lr := launchIn(t)
		lr.ScanFollows = true
		steps := happy(child)
		steps.userSpec = func(r launchRequest) (Spec, error) {
			s := r.Spec
			s.Project = filepath.Join(s.Project, "gone")
			return s, nil
		}
		w := startLauncher(t, steps)
		w.send(lr)
		require.True(t, w.event().Started)
		w.send(helperControl{Scan: scanPlan(t)})
		child.finish()
		ev := w.event()
		require.NotNil(t, ev.Scan)
		assert.NotEmpty(t, ev.Scan.Unavailable)
	})
}

// A launcher that cannot send its report ends without an exit, which the broker
// does not take for a clean run.
func TestLauncherEndsWithoutAnExitWhenItCannotReport(t *testing.T) {
	old := scanPlanWait
	scanPlanWait = 50 * time.Millisecond
	t.Cleanup(func() { scanPlanWait = old })
	child := newStubChild(0)
	lr := launchIn(t)
	lr.ScanFollows = true
	w := startLauncher(t, happy(child))
	w.send(lr)
	require.True(t, w.event().Started)
	_ = w.helper.Close()
	assert.Equal(t, exitSetupFailed, w.status())
}

func TestLauncherKillsTheRunWhenItCannotSayItStarted(t *testing.T) {
	child := newStubChild(0)
	mine, theirs := unixPair(t)
	require.NoError(t, writeFrame(mine, launchIn(t), maxStartFrame))
	_ = mine.Close()
	exit := make(chan int, 1)
	go func() { exit <- serveLauncher(theirs, io.Discard, happy(child)) }()
	select {
	case code := <-exit:
		assert.Equal(t, exitSetupFailed, code)
	case <-time.After(10 * time.Second):
		t.Fatal("the launcher did not end")
	}
	child.mu.Lock()
	defer child.mu.Unlock()
	assert.True(t, child.killed)
}
