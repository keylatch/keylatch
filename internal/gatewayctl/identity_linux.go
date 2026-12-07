//go:build linux

package gatewayctl

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// verifyProcess reads the executable and arguments from /proc, which keeps a path with spaces whole.
func verifyProcess(_ context.Context, pid int) (matched, checked bool) {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false, false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(raw) == 0 {
		return false, false
	}
	args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	return matchesGateway(strings.TrimSuffix(exe, " (deleted)"), args[1:]), true
}
