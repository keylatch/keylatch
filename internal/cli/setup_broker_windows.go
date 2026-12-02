package cli

import (
	"os"
	"path/filepath"
	"strings"
)

// systemSudo has no meaning on Windows.
func systemSudo() string { return "" }

// systemPowerShell is Windows PowerShell at its fixed place under the system
// directory.
func systemPowerShell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return ""
	}
	p := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// adminOnlyWritable reports that path is under a Program Files or the system
// directory, which only administrators can write to.
func adminOnlyWritable(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	resolved = strings.ToLower(filepath.Clean(resolved))
	for _, name := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"} {
		if root := os.Getenv(name); root != "" && strings.HasPrefix(resolved, strings.ToLower(filepath.Clean(root))+`\`) {
			return true
		}
	}
	return false
}
