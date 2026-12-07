//go:build !darwin

package brokerd

import "net"

// launchdListener has nothing to give where there is no launchd.
func launchdListener() (*net.UnixListener, bool) { return nil, false }
