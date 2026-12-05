package contained

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/redactor"
)

// A run through Remote, a helper that reads who the run is for from the caller's
// descriptor and a launcher that builds real namespaces as that user: the output
// and the exit status come back, and the forwarder reaches the broker's egress
// socket through the connection factory, with no path to it in the sandbox.
func TestRemoteRunsACommandThroughTheHelperAsTheCaller(t *testing.T) {
	requireNamespaces(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.identify = filePeerUID
		w.h.lookup = accountOf
		w.h.acceptable = func(uint32) string { return "" }
		self, _ := os.Executable()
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
				buf := make([]byte, 5)
				_, _ = io.ReadFull(c, buf)
				_, _ = c.Write(append([]byte("pong:"), append(buf[:4], '\n')...))
			}()
		}
	}()

	callerA, _ := unixPair(t)
	spec := Spec{
		Argv:    []string{bash, "-c", `for n in 3 4 5 6 7 8; do [ -e /proc/$$/fd/$n ] && echo "open:$n"; done; exec 3<>/dev/tcp/127.0.0.1/3128; echo ping >&3; read -r line <&3; echo "got:$line"; ls /run/keylatch 2>&1; ls /proc/$$/fd | tr '\n' ' '; exit 5`},
		Env:     []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + DefaultHome},
		Project: project, EgressDir: egress, RootDir: base, Caller: callerA,
	}
	child, err := (&Remote{Socket: w.socket}).Start(spec)
	require.NoError(t, err)
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&out, child.Stdout()); close(copied) }()
	code, err := child.Wait()
	require.NoError(t, err)
	<-copied
	assert.Equal(t, 5, code)
	assert.Contains(t, out.String(), "got:pong:ping", "the forwarder reached the egress socket through the factory")
	assert.Contains(t, out.String(), "No such file", "the sandbox has no path to the egress socket")
	assert.NotContains(t, strings.Fields(out.String()), "4", "the factory descriptor is not inherited by the command")
	before, _, _ := strings.Cut(out.String(), "got:")
	assert.NotContains(t, before, "open:", "nor is the socket to the helper: the command has no descriptor above 2 before it opens one (%q)", before)
	entries, _ := os.ReadDir(w.h.runRoot)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), "klr-", "the run's directory is removed")
	}
}

func TestRemoteKillEndsTheRun(t *testing.T) {
	requireNamespaces(t)
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.identify = filePeerUID
		w.h.lookup = accountOf
		w.h.acceptable = func(uint32) string { return "" }
		self, _ := os.Executable()
		w.h.spawn = spawnLauncher(self)
	})
	base, err := os.MkdirTemp("/tmp", "klr")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	project, egress := filepath.Join(base, "p"), filepath.Join(base, "e")
	for _, d := range []string{project, egress} {
		require.NoError(t, os.Mkdir(d, 0o700))
	}
	caller, _ := unixPair(t)
	child, err := (&Remote{Socket: w.socket}).Start(Spec{
		Argv: []string{"sleep", "600"}, Env: []string{"PATH=/usr/bin:/bin"}, Project: project, EgressDir: egress, RootDir: base, Caller: caller,
	})
	require.NoError(t, err)
	child.Kill()
	done := make(chan struct{})
	go func() { _, _ = child.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Kill did not end the run")
	}
	// A run that was killed leaves no directory behind.
	assert.Eventually(t, func() bool {
		entries, _ := os.ReadDir(w.h.runRoot)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "klr-") {
				return false
			}
		}
		return true
	}, 10*time.Second, 50*time.Millisecond, "a killed run's directory is removed")
}

// The launcher, which runs as the user, looks in the project for what the run
// wrote with only tags of the value, and reports where; the one who holds the
// value confirms it.
func TestRemoteReportsWhatTheRunWroteWithoutHoldingTheValue(t *testing.T) {
	requireNamespaces(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.identify = filePeerUID
		w.h.lookup = accountOf
		w.h.acceptable = func(uint32) string { return "" }
		self, _ := os.Executable()
		w.h.spawn = spawnLauncher(self)
	})
	base, err := os.MkdirTemp("/tmp", "kls")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	project, egress := filepath.Join(base, "p"), filepath.Join(base, "e")
	for _, d := range []string{project, egress} {
		require.NoError(t, os.Mkdir(d, 0o700))
	}
	l, err := net.Listen("unix", filepath.Join(egress, EgressSocket))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	callerA, _ := unixPair(t)
	spec := Spec{
		Argv:    []string{bash, "-c", `printf '%s' ` + scanSecret + ` > leaked.txt; echo clean > fine.txt`},
		Env:     []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + DefaultHome},
		Project: project, EgressDir: egress, RootDir: base, Caller: callerA,
		Scan: scanPlan(t),
	}
	child, err := (&Remote{Socket: w.socket}).Start(spec)
	require.NoError(t, err)
	go func() { _, _ = io.Copy(io.Discard, child.Stdout()) }()
	code, err := child.Wait()
	require.NoError(t, err)
	require.Zero(t, code)

	scanner, ok := child.(LeakScanner)
	require.True(t, ok)
	rep := scanner.LeakScan()
	require.NotNil(t, rep)
	assert.Empty(t, rep.Unavailable)
	m := redactor.NewMatcher([]byte(scanSecret))
	var confirmed []string
	for _, h := range rep.Hits {
		if m.Contains(h.Data) {
			confirmed = append(confirmed, h.Path)
		}
	}
	assert.Equal(t, []string{"leaked.txt"}, confirmed)
}
