//go:build !windows

package paths

// defaultControlPipe is empty off Windows: the control socket is a Unix socket.
func defaultControlPipe(Lookup) string { return "" }
