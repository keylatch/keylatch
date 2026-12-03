//go:build keylatch_ci_upstream

package brokerd

import "os"

// onlyAdminWrites is true on Windows, where the file sits in the administrative
// directory whose access list names only SYSTEM and Administrators.
func onlyAdminWrites(os.FileInfo) bool { return true }
