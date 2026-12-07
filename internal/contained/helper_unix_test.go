//go:build darwin || linux

package contained

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// unixPair returns the two ends of a connected Unix socket pair.
func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := socketPair()
	require.NoError(t, err)
	ends := make([]*net.UnixConn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair") //nolint:gosec // G115: a descriptor fits
		c, err := net.FileConn(f)
		_ = f.Close()
		require.NoError(t, err)
		ends[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = ends[i].Close() })
	}
	return ends[0], ends[1]
}

// helperWorld is a helper on a Unix socket of its own whose launcher is a
// goroutine, and the broker's side of the protocol.
type helperWorld struct {
	t      *testing.T
	h      *helper
	socket string
	// callerUID is who the descriptor of the caller says the run is for.
	callerUID atomic.Uint32

	mu       sync.Mutex
	launched []launchRequest
	signals  chan int
	killed   chan struct{}
	exit     int
}

func newHelperWorld(t *testing.T, mutate ...func(*helperWorld)) *helperWorld {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "klh")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	w := &helperWorld{t: t, socket: filepath.Join(dir, "h.sock"), signals: make(chan int, 4), killed: make(chan struct{}, 8), exit: 3}
	w.callerUID.Store(4242)
	broker := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	w.h = &helper{
		peer: peerUID, allowed: broker, runRoot: dir, log: io.Discard, maxRuns: 4, maxPerUID: 2,
		identify: func(*os.File) (uint32, error) { return w.callerUID.Load(), nil },
		lookup: func(uid uint32) (account, error) {
			return account{UID: uid, GID: uid, Groups: []uint32{uid, 100}}, nil
		},
		spawn: w.spawn,
	}
	w.h.acceptable = w.h.acceptableUID
	for _, m := range mutate {
		m(w)
	}
	l, err := net.Listen("unix", w.socket)
	if err != nil {
		t.Skipf("this host does not let tests create Unix sockets: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go w.h.serve(l)
	return w
}

// spawn starts a goroutine that behaves as the launcher: it says the run
// started, reports the signals it is sent and ends with the status when the
// first one arrives.
func (w *helperWorld) spawn(lr launchRequest, _ [3]*os.File, _ []*os.File) (*launcherProc, error) {
	w.mu.Lock()
	w.launched = append(w.launched, lr)
	w.mu.Unlock()
	mine, theirs := w.pair()
	done := make(chan struct{})
	var once sync.Once
	end := func() {
		once.Do(func() {
			_ = theirs.Close()
			select {
			case w.killed <- struct{}{}:
			default:
			}
			close(done)
		})
	}
	go func() {
		_ = writeFrame(theirs, helperEvent{Started: true}, maxFrame)
		var ctl helperControl
		if err := readFrame(theirs, &ctl, maxFrame); err != nil {
			end()
			return
		}
		w.signals <- ctl.Signal
		code := w.exit
		_ = writeFrame(theirs, helperEvent{Exit: &code}, maxFrame)
		end()
	}()
	return &launcherProc{conn: mine, kill: end, done: done}, nil
}

func (w *helperWorld) pair() (*net.UnixConn, *net.UnixConn) { return unixPair(w.t) }

func (w *helperWorld) dial(t *testing.T) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: w.socket, Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

func goodSpec(t *testing.T) Spec {
	t.Helper()
	return Spec{Argv: []string{"true"}, Env: []string{"PATH=/bin"}, Project: t.TempDir()}
}

// pipes returns the descriptors a start request carries.
func pipes(t *testing.T, n int) []int {
	t.Helper()
	fds := make([]int, n)
	for i := range fds {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		fds[i] = int(r.Fd())
	}
	return fds
}

func readEvent(t *testing.T, c net.Conn) helperEvent {
	t.Helper()
	var ev helperEvent
	require.NoError(t, readFrame(c, &ev, maxFrame))
	return ev
}

func start(t *testing.T, w *helperWorld) (*net.UnixConn, helperEvent) {
	t.Helper()
	c := w.dial(t)
	spec := goodSpec(t)
	require.NoError(t, sendStart(c, helperRequest{V: helperVersion, Op: opStart, Spec: &spec}, pipes(t, startFDs)))
	return c, readEvent(t, c)
}

func (w *helperWorld) launches() []launchRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]launchRequest(nil), w.launched...)
}

func TestHelperRefusesAPeerThatIsNotTheBroker(t *testing.T) {
	w := newHelperWorld(t, func(w *helperWorld) { w.h.allowed++ })
	c := w.dial(t)
	spec := goodSpec(t)
	_ = sendStart(c, helperRequest{V: helperVersion, Op: opStart, Spec: &spec}, pipes(t, startFDs))
	var ev helperEvent
	assert.Error(t, readFrame(c, &ev, maxFrame), "the helper closes the connection without an answer")
	assert.Empty(t, w.launches(), "nothing started for a peer of another uid")
}

// The helper starts a run as the uid it reads from the caller's own descriptor,
// and as no other.
func TestHelperStartsTheRunAsTheCallersUID(t *testing.T) {
	w := newHelperWorld(t)
	_, ev := start(t, w)
	require.True(t, ev.Started, ev.Error)
	got := w.launches()
	require.Len(t, got, 1)
	assert.Equal(t, uint32(4242), got[0].UID)
	assert.Equal(t, uint32(4242), got[0].GID, "the group is the account's, from the account database")
	assert.Equal(t, []uint32{4242, 100}, got[0].Groups)
	assert.Equal(t, w.h.runRoot, filepath.Dir(got[0].RunDir))
	assert.Empty(t, got[0].Spec.RootDir, "the launcher chooses the root from the run's directory")
}

func TestHelperTakesNoUIDFromTheRequest(t *testing.T) {
	w := newHelperWorld(t)
	for name, body := range map[string]string{
		"a uid field":        `{"v":1,"op":"start","uid":0,"spec":{"argv":["x"],"env":["A=b"],"project":"/p"}}`,
		"a uid in the spec":  `{"v":1,"op":"start","spec":{"argv":["x"],"env":["A=b"],"project":"/p","uid":0}}`,
		"a launch request":   `{"v":1,"op":"start","spec":{"argv":["x"],"project":"/p"},"run_dir":"/x"}`,
		"the account fields": `{"v":1,"op":"start","gid":0,"groups":[0],"spec":{"argv":["x"],"project":"/p"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := w.dial(t)
			frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...) //nolint:gosec // G115: tests
			require.NoError(t, sendStart(c, helperRequest{}, nil))
			_ = c.Close()
			c = w.dial(t)
			fds := pipes(t, startFDs)
			n, _, err := c.WriteMsgUnix(frame, unix.UnixRights(fds...), nil)
			require.NoError(t, err)
			require.Equal(t, len(frame), n)
			ev := readEvent(t, c)
			assert.False(t, ev.Started)
			assert.Contains(t, ev.Error, "malformed request", "the error frame says why")
			assert.Contains(t, ev.Error, "unknown field")
		})
	}
	assert.Empty(t, w.launches())
}

func TestHelperRefusesWhomItWillNotRunAs(t *testing.T) {
	for name, tc := range map[string]struct {
		uid  uint32
		want string
	}{
		"root":               {0, "never started as root"},
		"a system account":   {105, "not a user account"},
		"just below users":   {MinUserUID - 1, "not a user account"},
		"above the range":    {MaxUserUID + 1, "not a user account"},
		"the broker account": {uint32(os.Getuid()), "broker's own account"}, //nolint:gosec // G115: a uid fits
	} {
		t.Run(name, func(t *testing.T) {
			w := newHelperWorld(t)
			w.callerUID.Store(tc.uid)
			_, ev := start(t, w)
			assert.False(t, ev.Started)
			assert.Contains(t, ev.Error, tc.want)
			assert.Empty(t, w.launches(), "no launcher started")
		})
	}
	t.Run("a caller descriptor that says nothing", func(t *testing.T) {
		w := newHelperWorld(t, func(w *helperWorld) {
			w.h.identify = func(*os.File) (uint32, error) { return 0, errors.New("no credentials") }
		})
		_, ev := start(t, w)
		assert.False(t, ev.Started)
		assert.Contains(t, ev.Error, "who the run is for")
		assert.Empty(t, w.launches())
	})
}

func TestHelperKillsTheRunWhenTheConnectionDrops(t *testing.T) {
	w := newHelperWorld(t)
	c, ev := start(t, w)
	require.True(t, ev.Started)
	_ = c.Close()
	select {
	case <-w.killed:
	case <-time.After(10 * time.Second):
		t.Fatal("the run outlived the connection that asked for it")
	}
}

func TestHelperDeliversSignalsAndTheExitStatus(t *testing.T) {
	w := newHelperWorld(t)
	w.exit = 7
	c, ev := start(t, w)
	require.True(t, ev.Started)
	require.NoError(t, writeFrame(c, helperControl{Signal: int(syscall.SIGTERM)}, maxFrame))
	select {
	case sig := <-w.signals:
		assert.Equal(t, int(syscall.SIGTERM), sig, "the signal reached the launcher")
	case <-time.After(10 * time.Second):
		t.Fatal("the launcher was not sent the signal")
	}
	end := readEvent(t, c)
	require.NotNil(t, end.Exit, "the broker is told how the run ended: %+v", end)
	assert.Equal(t, 7, *end.Exit)
}

func TestHelperEndsTheRunOnAMalformedControlFrame(t *testing.T) {
	w := newHelperWorld(t)
	c, ev := start(t, w)
	require.True(t, ev.Started)
	_, err := c.Write(binary.BigEndian.AppendUint32(nil, 3))
	require.NoError(t, err)
	_, err = c.Write([]byte("{x}"))
	require.NoError(t, err)
	select {
	case <-w.killed:
	case <-time.After(10 * time.Second):
		t.Fatal("a malformed control frame did not end the run")
	}
}

func TestHelperRefusesMalformedAndOversizedRequests(t *testing.T) {
	w := newHelperWorld(t)
	frame := func(body string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	} //nolint:gosec // G115: tests

	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"not JSON":            {frame("{not json"), "malformed request"},
		"an unknown field":    {frame(`{"v":1,"op":"start","extra":true}`), "unknown field"},
		"trailing data":       {frame(`{"v":1,"op":"start"} {}`), "trailing data"},
		"an empty frame":      {binary.BigEndian.AppendUint32(nil, 0), "larger than the protocol allows"},
		"an oversized length": {binary.BigEndian.AppendUint32(nil, maxStartFrame+1), "larger than the protocol allows"},
		"a wrong version":     {frame(`{"v":2,"op":"start","fields":"a newer broker has"}`), "protocol version 2"},
		"an unknown op":       {frame(`{"v":1,"op":"shell"}`), "unknown operation"},
	} {
		t.Run(name, func(t *testing.T) {
			c := w.dial(t)
			_, err := c.Write(tc.raw)
			require.NoError(t, err)
			ev := readEvent(t, c)
			assert.False(t, ev.Started)
			assert.Contains(t, ev.Error, tc.want)
		})
	}

	withRoot := goodSpec(t)
	withRoot.RootDir = "/tmp"
	withEgress := goodSpec(t)
	withEgress.EgressDir = "/tmp"
	withWrite := goodSpec(t)
	withWrite.ReadWrite = []string{"/tmp"}
	withHome := goodSpec(t)
	withHome.Home = "/home/x"
	for name, req := range map[string]helperRequest{
		"a start without a spec":       {V: helperVersion, Op: opStart},
		"a spec that names its root":   {V: helperVersion, Op: opStart, Spec: &withRoot},
		"a spec that names its egress": {V: helperVersion, Op: opStart, Spec: &withEgress},
		"a spec with writable paths":   {V: helperVersion, Op: opStart, Spec: &withWrite},
		"a spec that names a home":     {V: helperVersion, Op: opStart, Spec: &withHome},
		"a path of the broker's":       {V: helperVersion, Op: opStart, Spec: &Spec{Argv: []string{"true"}, Env: []string{"A=b"}, Project: filepath.Join(brokerStateRoots()[0], "users", "1001")}},
	} {
		t.Run(name, func(t *testing.T) {
			c := w.dial(t)
			require.NoError(t, sendStart(c, req, pipes(t, startFDs)))
			ev := readEvent(t, c)
			assert.False(t, ev.Started)
			assert.NotEmpty(t, ev.Error)
		})
	}
	t.Run("a start with too few descriptors", func(t *testing.T) {
		c := w.dial(t)
		spec := goodSpec(t)
		require.NoError(t, sendStart(c, helperRequest{V: helperVersion, Op: opStart, Spec: &spec}, pipes(t, 2)))
		assert.False(t, readEvent(t, c).Started)
	})
	assert.Empty(t, w.launches(), "no refused request started a run")
}

func TestHelperSurvivesAConnectionThatEndsMidFrame(t *testing.T) {
	w := newHelperWorld(t)
	c := w.dial(t)
	_, err := c.Write(binary.BigEndian.AppendUint32(nil, 100))
	require.NoError(t, err)
	_, err = c.Write([]byte(`{"v":1`))
	require.NoError(t, err)
	_ = c.Close()
	_, ev := start(t, w)
	assert.True(t, ev.Started, "the next request is served: %s", ev.Error)
}

func TestHelperDropsAConnectionThatNeverSendsItsRequest(t *testing.T) {
	old := helperRequestTimeout
	helperRequestTimeout = 200 * time.Millisecond
	defer func() { helperRequestTimeout = old }()
	w := newHelperWorld(t)
	c := w.dial(t)
	begun := time.Now()
	var ev helperEvent
	err := readFrame(c, &ev, maxFrame)
	assert.True(t, err != nil || ev.Error != "", "the helper gave up on the silent connection")
	assert.Less(t, time.Since(begun), 5*time.Second)
}

func TestHelperCapsTheRunsAtOnce(t *testing.T) {
	w := newHelperWorld(t, func(w *helperWorld) { w.h.maxPerUID = 1 })
	_, ev := start(t, w)
	require.True(t, ev.Started)
	_, again := start(t, w)
	assert.False(t, again.Started)
	assert.Contains(t, again.Error, "already has 1 runs", "one account may not take every slot")

	w.callerUID.Store(4243)
	other, ev := start(t, w)
	require.True(t, ev.Started, "another account still has its own: %s", ev.Error)
	_ = other

	full := newHelperWorld(t, func(w *helperWorld) { w.h.maxRuns = 1 })
	_, ev = start(t, full)
	require.True(t, ev.Started)
	full.callerUID.Store(4244)
	_, over := start(t, full)
	assert.False(t, over.Started)
	assert.Contains(t, over.Error, "too many runs at once")
}

// An error to accept a connection that is not the listener's closing does not end
// the helper.
type flakyListener struct {
	net.Listener
	once sync.Once
}

func (l *flakyListener) Accept() (net.Conn, error) {
	var err error
	l.once.Do(func() { err = errors.New("too many open files") })
	if err != nil {
		return nil, err
	}
	return l.Listener.Accept()
}

func TestHelperKeepsServingAfterAnAcceptError(t *testing.T) {
	w := newHelperWorld(t)
	dir := t.TempDir()
	socket := filepath.Join(dir, "f.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go w.h.serve(&flakyListener{Listener: l})
	w.socket = socket
	_, ev := start(t, w)
	assert.True(t, ev.Started, ev.Error)
}

func TestRefuseBrokerStateNamesTheStateAndWhatHoldsIt(t *testing.T) {
	roots := brokerStateRoots()
	for _, root := range roots {
		for _, p := range []string{root, filepath.Join(root, "users", "1001"), filepath.Join(root, "broker.sock"), filepath.Dir(root)} {
			assert.NotEmpty(t, refuseBrokerState(p), p)
		}
	}
	assert.NotEmpty(t, refuseBrokerState("/"))
	assert.Empty(t, refuseBrokerState(t.TempDir()))
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(filepath.Dir(roots[0]), link))
	assert.NotEmpty(t, refuseBrokerState(link), "a symlink to a directory that holds the state is refused")
}

func TestAcceptableUIDMatchesTheBrokersRange(t *testing.T) {
	h := &helper{allowed: 996}
	for uid, ok := range map[uint32]bool{0: false, 1: false, MinUserUID - 1: false, 996: false, MinUserUID: true, 1001: true, MaxUserUID: true, MaxUserUID + 1: false} {
		assert.Equal(t, ok, h.acceptableUID(uid) == "", "uid %d", uid)
	}
}

// userSpec resolves and checks as the user.
func TestUserSpecChecksTheProjectAsTheUser(t *testing.T) {
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	state := t.TempDir()
	old := brokerStateRoots
	brokerStateRoots = func() []string { return []string{state} }
	defer func() { brokerStateRoots = old }()

	project, home := realTempDir(t), realTempDir(t)
	caches := ToolchainCaches(home)
	require.NoError(t, os.MkdirAll(caches[0], 0o700))
	cache := caches[0]
	lr := launchRequest{UID: me, Home: home, RunDir: t.TempDir(), Spec: Spec{Argv: []string{"true"}, Env: []string{"A=b"}, Project: project, ReadOnly: []string{cache, caches[1]}}}

	got, err := userSpec(lr)
	require.NoError(t, err)
	assert.Equal(t, project, got.Project)
	assert.Equal(t, project, got.Dir)
	assert.Equal(t, []string{cache}, got.ReadOnly, "a cache the user does not have is skipped")
	assert.Equal(t, launchEgressFD, got.EgressFD)
	assert.NotZero(t, got.ProjectIno, "the project's identity is recorded for the check after the bind")

	t.Run("a project the user does not own", func(t *testing.T) {
		other := lr
		other.UID = me + 1
		_, err := userSpec(other)
		assert.ErrorContains(t, err, "is not owned by you")
	})
	t.Run("a project under /tmp that the helper cannot see", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("the helper's /tmp is private on Linux")
		}
		bad := lr
		bad.Spec.Project = "/tmp/klproject-that-is-not-here"
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "under /tmp")
	})
	t.Run("the broker's state", func(t *testing.T) {
		bad := lr
		bad.Spec.Project = state
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "not available to contained runs")
	})
	t.Run("a project that is a link into the state", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "p")
		require.NoError(t, os.Symlink(state, link))
		bad := lr
		bad.Spec.Project = link
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "not available to contained runs")
	})
	t.Run("a cache that is a link into the state", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Dir(caches[2]), 0o700))
		require.NoError(t, os.Symlink(state, caches[2]))
		bad := lr
		bad.Spec.ReadOnly = []string{caches[2]}
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "not available to contained runs")
	})
	t.Run("a read-only path that is no toolchain cache", func(t *testing.T) {
		bad := lr
		bad.Spec.ReadOnly = []string{project}
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "not one of the toolchain caches")
	})
	t.Run("a writable path or a home from the request", func(t *testing.T) {
		bad := lr
		bad.Spec.ReadWrite = []string{project}
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "no extra writable path")
		bad = lr
		bad.Spec.Home = "/home/x"
		_, err = userSpec(bad)
		assert.ErrorContains(t, err, "no home of its own")
	})
	t.Run("not a directory", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(f, nil, 0o600))
		bad := lr
		bad.Spec.Project = f
		_, err := userSpec(bad)
		assert.Error(t, err)
	})
}

// realTempDir is a new directory under the temporary directory by its real path,
// which is what userSpec returns: on macOS the temporary directory is a link.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func TestVerifyAccountRefusesAnotherAccount(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		t.Skip("a process of root can always become root, which the check refuses")
	}
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	groups, err := os.Getgroups()
	require.NoError(t, err)
	var gs []uint32
	for _, g := range groups {
		gs = append(gs, uint32(g)) //nolint:gosec // G115: a gid fits
	}
	ok := launchRequest{UID: me, GID: uint32(os.Getgid()), Groups: gs} //nolint:gosec // G115: a gid fits
	assert.NoError(t, verifyAccount(ok))
	bad := ok
	bad.UID++
	assert.ErrorContains(t, verifyAccount(bad), "runs as uid")
	bad = ok
	bad.GID++
	assert.ErrorContains(t, verifyAccount(bad), "runs as gid")
	bad = ok
	bad.Groups = append(append([]uint32(nil), gs...), 4242)
	assert.ErrorContains(t, verifyAccount(bad), "groups")
}

func TestRemoteSaysWhatToDoWhenTheHelperIsMissing(t *testing.T) {
	// A short path: a Unix socket's name is limited to about a hundred bytes.
	dir, err := os.MkdirTemp("/tmp", "klm")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_, err = (&Remote{Socket: filepath.Join(dir, "none.sock")}).dial()
	assert.ErrorContains(t, err, "sudo keylatch setup broker")
}

func TestRemoteSaysWhereToLookWhenTheHelperHangsUp(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "klh")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "h.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1<<16)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	project := t.TempDir()
	caller, _ := unixPair(t)
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	_, err = (&Remote{Socket: socket}).Start(Spec{Argv: []string{"true"}, Env: []string{"A=b"}, Project: project, EgressDir: project, RootDir: project, Caller: caller, ProxyListener: proxy, ProxyToken: "token"})
	assert.ErrorContains(t, err, helperLogHint)
}

// The credentials of the user's home are refused whatever a path is called: by
// identity, so a link, or a path that names the same directory another way,
// reaches the same answer.
func TestUserSpecRefusesWhatReachesTheUsersCredentials(t *testing.T) {
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	home := realTempDir(t)
	ssh := filepath.Join(home, ".ssh")
	require.NoError(t, os.Mkdir(ssh, 0o700))
	project := realTempDir(t)
	lr := launchRequest{UID: me, Home: home, RunDir: t.TempDir(), Spec: Spec{Argv: []string{"true"}, Env: []string{"A=b"}, Project: project}}
	_, err := userSpec(lr)
	require.NoError(t, err)

	link := filepath.Join(t.TempDir(), "p")
	require.NoError(t, os.Symlink(ssh, link))
	inside := filepath.Join(ssh, "keys")
	require.NoError(t, os.Mkdir(inside, 0o700))
	for name, path := range map[string]string{
		"a link to ~/.ssh":      link,
		"~/.ssh":                ssh,
		"the home":              home,
		"below ~/.ssh":          inside,
		"~/.ssh by another way": filepath.Join(ssh, "keys", "..", "..", ".ssh"),
	} {
		t.Run(name, func(t *testing.T) {
			bad := lr
			bad.Spec.Project = path
			_, err := userSpec(bad)
			assert.ErrorContains(t, err, "not available to contained runs")
		})
	}
	t.Run("a cache that is ~/.ssh", func(t *testing.T) {
		cache := ToolchainCaches(home)[0]
		require.NoError(t, os.MkdirAll(filepath.Dir(cache), 0o700))
		require.NoError(t, os.Symlink(ssh, cache))
		bad := lr
		bad.Spec.ReadOnly = []string{cache}
		_, err := userSpec(bad)
		assert.ErrorContains(t, err, "not available to contained runs")
	})
}

// refuseReaching compares what paths are on the disk, so a path that names a
// directory by another route is the directory: it is given the link itself, as a
// spelling no string comparison would connect to the target.
func TestRefuseReachingComparesIdentityNotSpelling(t *testing.T) {
	target := realTempDir(t)
	inner := filepath.Join(target, "inner")
	require.NoError(t, os.Mkdir(inner, 0o700))
	alias := filepath.Join(t.TempDir(), "alias")
	require.NoError(t, os.Symlink(target, alias))
	assert.NotEmpty(t, refuseReaching(alias, []string{target}), "the alias is the directory")
	assert.NotEmpty(t, refuseReaching(filepath.Join(alias, "inner"), []string{target}), "below the alias is below the directory")
	assert.NotEmpty(t, refuseReaching(alias, []string{inner}), "the alias holds what the directory holds")
	assert.Empty(t, refuseReaching(realTempDir(t), []string{target}))
	assert.Empty(t, refuseReaching(target, []string{""}), "an empty entry reaches nothing")
}
