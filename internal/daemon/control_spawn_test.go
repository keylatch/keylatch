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
	require.NoError(t, daemon.StartServe(bin, ready, 5*time.Second))
}

func TestStartServeReportsADaemonThatExits(t *testing.T) {
	err := daemon.StartServe(fakeDaemon(t, "exit 1\n"), func() bool { return false }, 5*time.Second)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not start")
}

func TestStartServeStopsADaemonThatNeverAnswers(t *testing.T) {
	start := time.Now()
	err := daemon.StartServe(fakeDaemon(t, "exec sleep 30\n"), func() bool { return false }, 300*time.Millisecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not answer in time")
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestStartServeReportsAMissingBinary(t *testing.T) {
	err := daemon.StartServe(filepath.Join(t.TempDir(), "absent"), func() bool { return true }, time.Second)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "could not start keylatchd")
}

// A start that loses the socket to a concurrent one exits, and the winner answers.
func TestStartServeAcceptsADaemonThatLostTheSocketToAnother(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "other-daemon-up")
	ready := func() bool { _, err := os.Stat(marker); return err == nil }
	require.NoError(t, daemon.StartServe(fakeDaemon(t, ": > \""+marker+"\"\nexit 1\n"), ready, 5*time.Second))
}
