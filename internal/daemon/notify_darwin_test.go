//go:build darwin

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSendFirstLaunchNotification_StuckNotifierIsBounded(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nsleep 300\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terminal-notifier"), []byte(script), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	prev := notifyTimeout
	notifyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { notifyTimeout = prev })

	start := time.Now()
	SendFirstLaunchNotification()
	require.Less(t, time.Since(start), 5*time.Second)
}
