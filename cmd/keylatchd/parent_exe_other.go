//go:build !linux && !darwin && !windows

package main

import "errors"

// parentExecutable has no reliable answer here, so the caller falls back to a
// presence prompt.
func parentExecutable() (string, error) {
	return "", errors.New("keylatchd: the parent executable cannot be determined on this platform")
}
