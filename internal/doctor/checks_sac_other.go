//go:build !windows

package doctor

// smartAppControlChecks is empty off Windows, where there is no Smart App
// Control.
func smartAppControlChecks() []namedCheck { return nil }
