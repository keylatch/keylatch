//go:build windows && !keylatch_ci_presence

package brokerd

// PresenceBuildNote is empty in every build but a test presence build.
func PresenceBuildNote() string { return "" }
