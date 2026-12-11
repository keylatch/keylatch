//go:build !windows

package cli

// systemFolder has no answer where the folders do not come from the system.
func systemFolder(string) string { return "" }
