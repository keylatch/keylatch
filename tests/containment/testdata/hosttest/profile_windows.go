//go:build windows

package hosttest

import "testing"

// ProfileInForce is empty where no profile confines the run.
func (h *HostSandbox) ProfileInForce(*testing.T) string { return "" }
