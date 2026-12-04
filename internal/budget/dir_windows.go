//go:build windows

package budget

// syncDir does nothing: Windows cannot fsync a directory, and a rename there
// is journalled by the file system.
func syncDir(string) error { return nil }
