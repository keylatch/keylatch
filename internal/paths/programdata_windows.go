package paths

import "golang.org/x/sys/windows"

// ProgramData is the machine's ProgramData folder, asked of the system and
// never read from the environment, which an elevated command may have been
// started with a changed value of.
func ProgramData() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil {
		return dir
	}
	return `C:\ProgramData`
}
