//go:build windows

package cli

import "golang.org/x/sys/windows"

// systemFolder returns a folder of Windows by the name of the environment
// variable that usually holds it. It asks the system, since a program of the
// same user can change an environment variable.
func systemFolder(name string) string {
	ids := map[string]*windows.KNOWNFOLDERID{
		"ProgramFiles":      windows.FOLDERID_ProgramFiles,
		"ProgramFiles(x86)": windows.FOLDERID_ProgramFilesX86,
		"ProgramW6432":      windows.FOLDERID_ProgramFiles,
		"LOCALAPPDATA":      windows.FOLDERID_LocalAppData,
		"APPDATA":           windows.FOLDERID_RoamingAppData,
		"ProgramData":       windows.FOLDERID_ProgramData,
		"USERPROFILE":       windows.FOLDERID_Profile,
	}
	id, ok := ids[name]
	if !ok {
		return ""
	}
	dir, err := windows.KnownFolderPath(id, 0)
	if err != nil {
		return ""
	}
	return dir
}
