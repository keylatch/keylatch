//go:build !linux && !windows

package gatewayctl

import (
	"context"
	"strconv"
	"strings"

	kexec "github.com/keylatch/keylatch/internal/exec"
)

// verifyProcess takes the executable path from `ps -o comm=`, which keeps spaces whole, and requires the arguments to start with it.
func verifyProcess(ctx context.Context, pid int) (matched, checked bool) {
	ps := kexec.Resolve("ps")
	comm, ok := psField(ctx, ps, pid, "comm=")
	if !ok {
		return false, false
	}
	args, ok := psField(ctx, ps, pid, "args=")
	if !ok || !strings.HasPrefix(args, comm) {
		return false, false
	}
	return matchesGateway(comm, strings.Fields(args[len(comm):])), true
}

func psField(ctx context.Context, ps string, pid int, field string) (string, bool) {
	if ps == "" {
		return "", false
	}
	out, _, code, err := kexec.DefaultRunner.Run(ctx, ps, []string{"-p", strconv.Itoa(pid), "-o", field}, nil)
	text := strings.TrimSpace(string(out))
	if err != nil || code != 0 || text == "" {
		return "", false
	}
	return text, true
}
