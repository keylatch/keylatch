package main

import "os"

// keyFDModeAllowed accepts only a pipe or a socket for the IPC key: a
// character device such as /dev/zero or a regular file can be supplied by any
// process of the same user.
func keyFDModeAllowed(m os.FileMode) bool {
	return m&(os.ModeNamedPipe|os.ModeSocket) != 0 && m&os.ModeCharDevice == 0
}
