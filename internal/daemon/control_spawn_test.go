//go:build !windows

package daemon_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/daemon"
)

// fakeDaemon writes an executable shell script with the given body.
func fakeDaemon(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keylatchd")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700))
	return path
}

func TestStartServeReturnsOnceTheDaemonAnswers(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "up")
	bin := fakeDaemon(t, `[ "$1" = serve ] || exit 3
: > "`+marker+`"
exec sleep 30
`)
	ready := func() bool { _, err := os.Stat(marker); return err == nil }
	require.NoError(t, daemon.StartServe(bin, os.Environ(), ready, 5*time.Second))
}

func TestStartServeReportsADaemonThatExits(t *testing.T) {
	err := daemon.StartServe(fakeDaemon(t, "exit 1\n"), os.Environ(), func() bool { return false }, 5*time.Second)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not start")
}

func TestStartServeStopsADaemonThatNeverAnswers(t *testing.T) {
	start := time.Now()
	err := daemon.StartServe(fakeDaemon(t, "exec sleep 30\n"), os.Environ(), func() bool { return false }, 300*time.Millisecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not answer in time")
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestStartServeReportsAMissingBinary(t *testing.T) {
	err := daemon.StartServe(filepath.Join(t.TempDir(), "absent"), os.Environ(), func() bool { return true }, time.Second)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not start keylatchd")
}

// A start that loses the socket to a concurrent one exits, and the winner answers.
func TestStartServeAcceptsADaemonThatLostTheSocketToAnother(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "other-daemon-up")
	ready := func() bool { _, err := os.Stat(marker); return err == nil }
	require.NoError(t, daemon.StartServe(fakeDaemon(t, ": > \""+marker+"\"\nexit 1\n"), os.Environ(), ready, 5*time.Second))
}

func TestStartServeGivesTheDaemonOnlyTheEnvironmentItIsPassed(t *testing.T) {
	out := filepath.Join(t.TempDir(), "seen")
	bin := fakeDaemon(t, `echo "[$ONLY_THIS][$LEAK]" > "`+out+`"
exec sleep 30
`)
	t.Setenv("LEAK", "from-the-parent")
	ready := func() bool { _, err := os.Stat(out); return err == nil }
	require.NoError(t, daemon.StartServe(bin, []string{"ONLY_THIS=yes", "PATH=" + os.Getenv("PATH")}, ready, 5*time.Second))
	time.Sleep(100 * time.Millisecond)
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "[yes][]\n", string(got))
}
