//go:build !windows && !darwin

package brokerd

import "github.com/keylatch/keylatch/internal/control"

// bindSessions adapts the session table to the platform. On Linux the table
// classifies by control group and ancestry and the extension is the broker's
// own.
func bindSessions(*Config, *Sessions) func(control.Extension) control.Extension {
	return func(next control.Extension) control.Extension { return next }
}
