package cli

import "errors"

// chownNoFollow is for macOS: Windows hands files over with access lists.
func chownNoFollow(string, int, int) error { return errors.New("not supported on Windows") }
