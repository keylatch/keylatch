//go:build keylatch_testhooks

package kek

import "runtime"

// goosOverride, when set, stands in for the platform; SimulateMacKeychain sets it.
var goosOverride string

func identityGOOS() string {
	if goosOverride != "" {
		return goosOverride
	}
	return runtime.GOOS
}
