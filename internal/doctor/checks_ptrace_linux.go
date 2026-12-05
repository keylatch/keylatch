package doctor

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const yamaPtraceScope = "/proc/sys/kernel/yama/ptrace_scope"

// ptraceScopeRow reports kernel.yama.ptrace_scope. At 0 any process of an
// account may attach to every other process of that account and read its memory;
// at 1 only a parent may attach to its descendants. The setting protects an
// account's processes from each other. It does not protect a contained run's
// sandbox from the in-user daemon's account, which owns the sandbox's user
// namespace and so may attach at any value, with the in-user daemon and with the
// system broker alike: the sandbox runs as the user either way, and what
// protects the value is that the sandbox holds placeholders only.
func ptraceScopeRow(read func() ([]byte, error), brokered bool) Status {
	st := Status{Name: "kernel.yama.ptrace_scope", Section: "environment", OK: true, Tags: []string{"linux", "sandbox"}}
	raw, err := read()
	if err != nil {
		if os.IsPermission(err) {
			st.Warn = true
			st.Detail = "kernel.yama.ptrace_scope could not be read: " + err.Error()
		} else {
			st.Detail = "the Yama ptrace restriction is not present on this kernel"
		}
		return st
	}
	scope, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	switch {
	case err != nil:
		st.Warn = true
		st.Detail = fmt.Sprintf("kernel.yama.ptrace_scope is not a number: %q", strings.TrimSpace(string(raw)))
	case scope == 0 && brokered:
		// The broker runs the sandbox as the user, and the sandbox holds
		// placeholders only; the setting concerns the user's other processes.
		st.Detail = "kernel.yama.ptrace_scope is 0: any process of your account can attach to any other process of your account"
	case scope == 0:
		st.Warn = true
		st.Detail = "kernel.yama.ptrace_scope is 0: any process of your account can attach to any other process of your account and read its memory"
		st.Fix = "set kernel.yama.ptrace_scope=1 (for example `echo kernel.yama.ptrace_scope=1 | sudo tee /etc/sysctl.d/10-ptrace.conf && sudo sysctl --system`) so a process can attach only to its own descendants. The setting protects your processes from each other; it does not close a contained run's sandbox to your own processes, which holds placeholders only"
	default:
		st.Detail = fmt.Sprintf("kernel.yama.ptrace_scope is %d", scope)
	}
	return st
}

// ptraceScopeChecks is the doctor row for the Yama ptrace restriction.
func ptraceScopeChecks() []namedCheck {
	return []namedCheck{plain("environment", func(context.Context) Status {
		_, err := os.Stat("/run/keylatch/broker.sock")
		return ptraceScopeRow(func() ([]byte, error) { return os.ReadFile(yamaPtraceScope) }, err == nil)
	})}
}
