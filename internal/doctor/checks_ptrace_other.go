//go:build !linux

package doctor

// ptraceScopeChecks is empty off Linux, which alone has the Yama ptrace setting.
func ptraceScopeChecks() []namedCheck { return nil }
