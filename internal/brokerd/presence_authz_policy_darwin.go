//go:build darwin && !keylatch_ci_presence

package brokerd

import (
	"errors"

	"github.com/keylatch/keylatch/internal/presence"
)

// PresenceBuildNote is empty in every build but a test presence build.
func PresenceBuildNote() string { return "" }

// grantAccepted decides whether a granted right counts as the requester's
// approval: someone authenticated, and it was the requester. A grant that
// names no one, or names someone else, is refused.
func grantAccepted(authenticated bool, who, requester uint32) bool {
	return authenticated && who == requester
}

// preAuthorized reports whether form was already granted the right before the
// dialog. A fresh authorization asked without interaction must report that
// interaction is needed; any other answer, success included, means a process
// of the requester evaluated the right earlier and holds the grant, so the
// request is refused.
func (h *AuthzHelper) preAuthorized(form []byte) bool {
	probe := append([]byte(nil), form...)
	defer clear(probe)
	_, _, err := h.CopyRights(probe, MacPresenceRight, "", false)
	return !errors.Is(err, presence.ErrAuthzNoSession)
}
