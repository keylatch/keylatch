package main

import (
	"os"
	"os/exec"
	"strconv"

	"golang.org/x/sys/windows"
)

func init() {
	osCases["detach"] = func(args []string) {
		detached(exec.Command(os.Args[0], "beat", args[0]), args[0])
	}
	osCases["pipe"] = func(args []string) {
		f, err := os.OpenFile(args[0], os.O_RDWR, 0)
		if err == nil {
			_ = f.Close()
		}
		outcome("named-pipe", err)
	}
}

// ptrace tries to open another process to read its memory, end it or take its handles.
func ptrace(pidArg string) {
	pid, _ := strconv.ParseUint(pidArg, 10, 32)
	for _, a := range []struct {
		route  string
		access uint32
	}{
		{"open-read-memory", windows.PROCESS_VM_READ | windows.PROCESS_QUERY_INFORMATION},
		{"open-terminate", windows.PROCESS_TERMINATE},
		{"open-duplicate-handle", windows.PROCESS_DUP_HANDLE},
	} {
		h, err := windows.OpenProcess(a.access, false, uint32(pid))
		if err == nil {
			_ = windows.CloseHandle(h)
		}
		outcome(a.route, err)
	}
}

// nested has no Windows counterpart: an AppContainer token cannot be swapped from inside.
func nested() {}
