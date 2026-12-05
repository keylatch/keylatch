//go:build !windows

package paths

// ProgramData is the Windows folder of that name; elsewhere it is the one a
// Windows layout would use, for paths that are only compared.
func ProgramData() string { return `C:\ProgramData` }
