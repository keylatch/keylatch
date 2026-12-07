//go:build darwin && !cgo

package main

import "errors"

// parentExecutable has no reliable answer without libproc, so the caller falls
// back to a presence prompt.
func parentExecutable() (string, error) {
	return "", errors.New("keylatchd: the parent executable needs a cgo build on macOS")
}
