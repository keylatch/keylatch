package brokerd

import "os"

// verifyRootOwned has nothing to check on Windows, which has no macOS helper.
func verifyRootOwned(string, string, uint32) error { return nil }

// verifyRootClosed has nothing to check on Windows, which has no macOS installer.
func verifyRootClosed(string, string) error { return nil }

// ownSystemFile and ownSystemDir are for macOS; Windows gives its copies through
// the Windows host.
func ownSystemFile(*os.File, os.FileMode) error { return nil }
func ownSystemDir(string) error                 { return nil }

func chmodChecked(path string, mode os.FileMode, _ bool, _ func(uint32) bool) error {
	return os.Chmod(path, mode)
}
func checkEntry(string, bool, func(uint32) bool) error                                 { return nil }
func ensureRootLog(string, func(*os.File, os.FileMode) error, func(uint32) bool) error { return nil }

func createNoFollow(path string, data []byte, mode os.FileMode) error {
	return os.WriteFile(path, data, mode)
}
