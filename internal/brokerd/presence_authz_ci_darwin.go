//go:build darwin && keylatch_ci_presence

package brokerd

// This file exists only in a build made with -tags keylatch_ci_presence, which
// the broker CI uses on a runner that has no one to answer the dialog and
// release builds never set. The CI harness redefines the presence right with
// the allow rule, so a grant authenticates no one; this build accepts that.

// PresenceBuildNote marks the build in the presence method's name, so
// `keylatch broker status` and doctor show it.
func PresenceBuildNote() string { return " (test presence build)" }

// liveRightRequired is false: the harness rewrites the right with the allow
// rule, and this build expects that.
func liveRightRequired() bool { return false }

// testPresenceGrant accepts a grant that authenticated no one. It is not
// inlined, so the release check can find it in a binary's symbols.
//
//go:noinline
func testPresenceGrant(authenticated bool, who, requester uint32) bool {
	return !authenticated || who == requester
}

func grantAccepted(authenticated bool, who, requester uint32) bool {
	return testPresenceGrant(authenticated, who, requester)
}
