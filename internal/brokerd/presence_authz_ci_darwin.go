//go:build darwin && keylatch_ci_presence

package brokerd

// This file exists only in a build made with -tags keylatch_ci_presence, which
// the broker CI uses on a runner that has no one to answer the dialog and
// release builds never set. The CI harness redefines the presence right with
// the allow rule, so a grant authenticates no one and the right is already
// satisfied before the dialog; this build accepts both.

// PresenceBuildNote marks the build in the presence method's name, so
// `keylatch broker status` and doctor show it.
func PresenceBuildNote() string { return " (test presence build)" }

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

// preAuthorized never refuses in a test presence build: the allow rule grants
// every authorization before it is evaluated.
func (*AuthzHelper) preAuthorized([]byte) bool { return false }
