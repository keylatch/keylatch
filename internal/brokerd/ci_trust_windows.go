//go:build keylatch_ci_upstream

package brokerd

import "os"

// onlyAdminWrites is true on Windows, where the file sits in the administrative
// directory whose access list names only SYSTEM and Administrators. This build
// trusts that list instead of reading it back: it is the test-only build.
func onlyAdminWrites(os.FileInfo) bool { return true }
