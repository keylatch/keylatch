//go:build darwin && !cgo

package presence

import (
	"errors"
	"net"
)

// Errors of an authorization check.
var (
	// ErrAuthzCancelled means the person closed the dialog or answered wrongly
	// until the system gave up.
	ErrAuthzCancelled = errors.New("presence: the authorization was declined")
	// ErrAuthzNoSession means the right needs a dialog and no login session
	// can show one, as over SSH.
	ErrAuthzNoSession = errors.New("presence: no login session can show the authorization dialog")
)

// AuthorizationFormLen is the length of an externalized authorization.
const AuthorizationFormLen = 32

// Authorization is unavailable in a build without cgo, which cannot reach the
// Security framework.
type Authorization struct{}

// NewAuthorization reports that the build cannot create an authorization.
func NewAuthorization() (*Authorization, error) {
	return nil, errors.Join(ErrUnavailable, errors.New("this build cannot reach Authorization Services"))
}

// Form returns nothing.
func (*Authorization) Form() []byte { return nil }

// Free does nothing.
func (*Authorization) Free() {}

// CopyRights always fails in a build without cgo.
func CopyRights([]byte, string, string, bool) (uint32, bool, error) {
	return 0, false, errors.Join(ErrUnavailable, errors.New("this build cannot reach Authorization Services"))
}

// SessionHasGraphics always fails in a build without cgo.
func SessionHasGraphics(int) (bool, error) {
	return false, errors.Join(ErrUnavailable, errors.New("this build cannot reach Authorization Services"))
}

// UIDOf always fails in a build without cgo.
func UIDOf(string) (uint32, error) {
	return 0, errors.Join(ErrUnavailable, errors.New("this build cannot look up accounts"))
}

// LaunchdListener always fails in a build without cgo.
func LaunchdListener(string) (net.Listener, error) {
	return nil, errors.Join(ErrUnavailable, errors.New("this build cannot take sockets from launchd"))
}
