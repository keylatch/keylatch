//go:build !keylatch_testhooks

package kek

import "runtime"

// identityGOOS is the platform whose identity store DefaultIdentityStore returns.
func identityGOOS() string { return runtime.GOOS }
