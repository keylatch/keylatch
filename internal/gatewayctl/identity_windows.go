//go:build windows

package gatewayctl

import (
	"context"

	"golang.org/x/sys/windows"
)

// verifyProcess checks the process's image path. The command line is not read here, so a Keylatch process that is not the gateway cannot be told apart.
func verifyProcess(_ context.Context, pid int) (matched, checked bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false, false
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return false, false
	}
	return isKeylatchExe(windows.UTF16ToString(buf[:size])), true
}
