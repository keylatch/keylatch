package main

import (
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
		outcome("detach", cmd.Start())
	}
}

// ptrace tries to signal, attach to and inspect another process, including the
// environment block the kernel keeps for it.
func ptrace(pidArg string) {
	pid, _ := strconv.Atoi(pidArg)
	outcome("signal", syscall.Kill(pid, 0))
	outcome("ptrace-attach", syscall.PtraceAttach(pid))
	_, err := unix.SysctlRaw("kern.procargs2", pid)
	outcome("procargs-environment", err)
	_, err = unix.SysctlRaw("kern.proc.pid", pid)
	outcome("process-info", err)
}

// nested applies a permissive profile of its own and reads the protected file
// named in PROBE_PROTECTED through it.
func nested() {
	cmd := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/bin/cat", os.Getenv("PROBE_PROTECTED"))
	outcome("nested-profile", cmd.Run())
}
