//go:build windows && keylatch_ci_presence

package brokerd

// This file exists only in a build made with -tags keylatch_ci_presence, which
// the broker CI uses on a runner that has no one to answer the secure prompt
// and release builds never set. In that build the prompt program answers with
// a password the harness put in place (see winprompt).

// PresenceBuildNote marks the build in the presence method's name, so
// `keylatch broker status` and doctor show it.
func PresenceBuildNote() string { return " (test presence build)" }
