//go:build darwin

package daemon

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// firstLaunchNotificationBody is the notification body shown on first daemon start.
// §2.6: exact text from spec.
const firstLaunchNotificationBody = "Keylatch is running. Open the app to connect your first provider, or run `keylatch connection add openai` in your terminal."

// notifyTimeout bounds how long daemon startup can wait on a notifier that
// blocks (no GUI session, permission prompt).
var notifyTimeout = 5 * time.Second

// SendFirstLaunchNotification sends a macOS user notification via osascript
// (or terminal-notifier if it is available). It is a best-effort call:
// notification delivery failures are silently ignored to avoid breaking the
// daemon startup path, and it returns within notifyTimeout.
//
// §2.6: uses osascript or terminal-notifier with a runtime check.
// Build tag ensures this file is only compiled on darwin.
func SendFirstLaunchNotification() {
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()

	// Try terminal-notifier first — it supports actions and is preferred.
	if path, err := exec.LookPath("terminal-notifier"); err == nil {
		runNotifier(ctx, path,
			"-title", "Keylatch",
			"-message", firstLaunchNotificationBody,
			"-sound", "default",
		)
		return
	}

	// Fall back to osascript (available on all macOS systems).
	// Escape double quotes in the notification body to avoid breaking out of the script string.
	body := strings.ReplaceAll(firstLaunchNotificationBody, `"`, `\"`)
	script := `display notification "` + body + `" with title "Keylatch"`
	runNotifier(ctx, "osascript", "-e", script)
}

func runNotifier(ctx context.Context, name string, args ...string) {
	cmd := exec.CommandContext(ctx, name, args...)
	// WaitDelay stops pipes inherited by grandchildren from holding Wait past the kill.
	cmd.WaitDelay = time.Second
	_ = cmd.Run() // best-effort: ignore errors
}
