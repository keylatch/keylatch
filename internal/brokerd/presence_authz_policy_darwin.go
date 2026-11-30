//go:build darwin && !keylatch_ci_presence

package brokerd

// PresenceBuildNote is empty in every build but a test presence build.
func PresenceBuildNote() string { return "" }

// liveRightRequired is true: the helper grants nothing unless the presence right
// in authorizationdb is the one the installer wrote.
func liveRightRequired() bool { return true }

// grantAccepted decides whether a granted right counts as the requester's
// approval: someone authenticated, and it was the requester. A grant that
// names no one, or names someone else, is refused.
func grantAccepted(authenticated bool, who, requester uint32) bool {
	return authenticated && who == requester
}
