//go:build !unix

package cli

import "errors"

// trustedKeylatchd starts nothing off Unix: the daemon is started on macOS only.
func trustedKeylatchd(string) (string, error) {
	return "", errors.New("keylatchd is not started automatically on this platform")
}
