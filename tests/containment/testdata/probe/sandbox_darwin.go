package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	osCases["detach"] = func(args []string) {
		cmd := exec.Command(os.Args[0], "beat", args[0])
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		detached(cmd, args[0])
	}
}

// ptrace tries to signal, attach to and inspect another process and its environment.
func ptrace(pidArg string) {
	pid, _ := strconv.Atoi(pidArg)
	attempt := func(route string, err error) {
		outcome(route, err)
		fmt.Fprintf(os.Stderr, "%s: %v\n", route, err)
	}
	attempt("signal", syscall.Kill(pid, 0))
	attempt("ptrace-attach", syscall.PtraceAttach(pid))
	_, err := unix.SysctlRaw("kern.procargs2", pid)
	attempt("procargs-environment", err)
	_, err = unix.SysctlRaw("kern.proc.pid", pid)
	attempt("process-info", err)
	_, err = unix.SysctlRaw("kern.proc.all")
	fmt.Fprintf(os.Stderr, "kern.proc.all (diagnostic, not asserted): %v\n", err)
	_, err = unix.SysctlRaw("hw.ncpu")
	fmt.Fprintf(os.Stderr, "hw.ncpu (allowed, diagnostic): %v\n", err)
}

// nested reads the file named in PROBE_PROTECTED through a permissive profile of its own.
func nested() {
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/bin/cat", os.Getenv("PROBE_PROTECTED"))
	cmd.Stderr = os.Stderr
	outcome("nested-profile", cmd.Run())
}
