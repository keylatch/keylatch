//go:build darwin && !keylatch_ci_presence

package brokerd

// PresenceBuildNote is empty in every build but a test presence build.
func PresenceBuildNote() string { return "" }

// grantAccepted decides whether a granted right counts as the requester's
// approval: someone authenticated, and it was the requester. A grant that
// names no one, or names someone else, is refused.
func grantAccepted(authenticated bool, who, requester uint32) bool {
	return authenticated && who == requester
}
