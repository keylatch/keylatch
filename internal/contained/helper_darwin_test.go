package contained

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The launcher the helper starts is this binary under another name.
func TestMain(m *testing.M) {
	MaybeRun()
	os.Exit(m.Run())
}

// connectedUnix returns the two ends of a Unix connection made the way a client
// reaches a daemon, by connecting to its listener, which is what gives each end
// the other's credentials.
func connectedUnix(t *testing.T) (client, server *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "klc")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "c.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		accepted <- c
	}()
	c, err := net.Dial("unix", l.Addr().String())
	require.NoError(t, err)
	s := <-accepted
	require.NotNil(t, s)
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c.(*net.UnixConn), s.(*net.UnixConn)
}

// The uid of a connection's peer comes from the system, for the connection and
// for a descriptor of it that was passed to another process.
func TestPeerUIDReadsTheLocalPeerCredentials(t *testing.T) {
	client, server := connectedUnix(t)
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	got, err := peerUID(server)
	require.NoError(t, err)
	assert.Equal(t, me, got)
	got, err = peerUID(client)
	require.NoError(t, err)
	assert.Equal(t, me, got)

	f, err := server.File()
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	got, err = filePeerUID(f)
	require.NoError(t, err)
	assert.Equal(t, me, got, "a duplicated descriptor reads the same peer")
}

func TestAccountOfReadsTheAccountDatabase(t *testing.T) {
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits
	a, err := accountOf(me)
	require.NoError(t, err)
	assert.Equal(t, me, a.UID)
	assert.Equal(t, uint32(os.Getgid()), a.GID, "the primary group is the account's own") //nolint:gosec // G115: a gid fits
	assert.Contains(t, a.Groups, a.GID, "the groups include the primary group")
}

func TestWithoutGroupIgnoresTheEffectiveGroup(t *testing.T) {
	assert.Equal(t, []int{12, 80}, withoutGroup([]int{20, 80, 12, 20, 80}, 20))
	assert.Equal(t, []int{12, 80}, withoutGroup([]int{80, 12}, 20))
	assert.Empty(t, withoutGroup([]int{20}, 20))
}

// A process that is not root cannot return to it, and verifyAccount says so by
// trying: it names the saved ids it cannot read.
func TestVerifyAccountTriesTheSavedIDs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a process of root can always become root, which the check refuses")
	}
	groups, err := os.Getgroups()
	require.NoError(t, err)
	lr := launchRequest{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())} //nolint:gosec // G115: ids fit
	for _, g := range groups {
		lr.Groups = append(lr.Groups, uint32(g)) //nolint:gosec // G115: ids fit
	}
	assert.NoError(t, verifyAccount(lr))
	// The effective group is in the list or not, as the system returns it.
	lr.Groups = append(lr.Groups, lr.GID)
	assert.NoError(t, verifyAccount(lr))
}

// Remote, a real helper and launcher as the test's own account, and Seatbelt: the
// forwarder is the broker's, behind the run's password, the sandbox holds a
// port and no path to the broker's egress socket, and the run's output and exit
// status come back.
func TestRemoteRunsACommandThroughTheHelperUnderSeatbelt(t *testing.T) {
	if _, err := os.Stat(sandboxExec); err != nil {
		t.Skip("sandbox-exec is not available")
	}
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.identify = filePeerUID
		w.h.lookup = accountOf
		w.h.acceptable = func(uint32) string { return "" }
		self, err := os.Executable()
		require.NoError(t, err)
		w.h.spawn = spawnLauncher(self)
	})
	base, err := os.MkdirTemp("/tmp", "klr")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	project, egress := filepath.Join(base, "p"), filepath.Join(base, "e")
	for _, d := range []string{project, egress} {
		require.NoError(t, os.Mkdir(d, 0o700))
	}
	l, err := net.Listen("unix", filepath.Join(egress, EgressSocket))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("pong\n"))
			}()
		}
	}()

	remote := &Remote{Socket: w.socket}
	proxy, err := remote.ListenProxy()
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	port := proxy.Addr().(*net.TCPAddr).Port
	const token = "run-password"
	_, caller := connectedUnix(t)
	spec := Spec{
		Argv: []string{"/bin/bash", "-c", `id -u
exec 3<>/dev/tcp/127.0.0.1/$PORT || exit 7
printf 'GET / HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic %s\r\n\r\n' "$AUTH" >&3
read -r line <&3
echo "got:$line"
ls "$EGRESS" 2>&1
exit 5`},
		Env: []string{
			"PATH=/usr/bin:/bin", "HOME=" + DefaultHome, "PORT=" + strconv.Itoa(port), "EGRESS=" + egress,
			"AUTH=" + base64.StdEncoding.EncodeToString([]byte("keylatch:"+token)),
		},
		Project: project, EgressDir: egress, RootDir: base, Caller: caller,
		ProxyPort: port, ProxyListener: proxy, ProxyToken: token,
	}
	child, err := remote.Start(spec)
	require.NoError(t, err)
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&out, child.Stdout()); close(copied) }()
	code, err := child.Wait()
	require.NoError(t, err)
	<-copied
	assert.Equal(t, 5, code)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.GreaterOrEqual(t, len(lines), 2, out.String())
	assert.Equal(t, strconv.Itoa(os.Getuid()), lines[0], "the run is the caller's account")
	assert.Equal(t, "got:pong", lines[1], "the forwarder reached the egress socket in the broker")
	assert.NotContains(t, out.String(), EgressSocket, "the sandbox cannot list the broker's egress directory")
	assert.Error(t, proxy.(*net.TCPListener).SetDeadline(time.Now()), "the run's end closed the forwarder's listener")
}

// Ending a run ends every process of its sandbox, though the sandbox is a
// process group of its own that the helper never signals.
func TestRemoteKillEndsTheSandboxAndItsProcesses(t *testing.T) {
	if _, err := os.Stat(sandboxExec); err != nil {
		t.Skip("sandbox-exec is not available")
	}
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.identify = filePeerUID
		w.h.lookup = accountOf
		w.h.acceptable = func(uint32) string { return "" }
		self, err := os.Executable()
		require.NoError(t, err)
		w.h.spawn = spawnLauncher(self)
	})
	base, err := os.MkdirTemp("/tmp", "klr")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	project, egress := filepath.Join(base, "p"), filepath.Join(base, "e")
	for _, d := range []string{project, egress} {
		require.NoError(t, os.Mkdir(d, 0o700))
	}
	remote := &Remote{Socket: w.socket}
	proxy, err := remote.ListenProxy()
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	_, caller := connectedUnix(t)
	const seconds = "7311"
	child, err := remote.Start(Spec{
		Argv: []string{"/bin/sh", "-c", "/bin/sleep " + seconds + " & wait"}, Env: []string{"PATH=/usr/bin:/bin"}, Project: project, EgressDir: egress, RootDir: base,
		Caller: caller, ProxyPort: proxy.Addr().(*net.TCPAddr).Port, ProxyListener: proxy, ProxyToken: "t",
	})
	require.NoError(t, err)
	alive := func() bool { return exec.Command("/usr/bin/pgrep", "-f", "sleep "+seconds).Run() == nil }
	require.Eventually(t, alive, 20*time.Second, 100*time.Millisecond, "the command never started")
	child.Kill()
	done := make(chan struct{})
	go func() { _, _ = child.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Kill did not end the run")
	}
	require.Eventually(t, func() bool { return !alive() }, 20*time.Second, 100*time.Millisecond, "a process of the sandbox outlived the run")
}
