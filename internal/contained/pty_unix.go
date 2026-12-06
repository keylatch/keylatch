//go:build darwin || linux

package contained

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func setWinsize(f *os.File, ws Winsize) error {
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: ws.Rows, Col: ws.Cols}) //nolint:gosec // G115: a descriptor fits in int
}

// ptyReader reports the end of a PTY master as EOF: reading it after the last
// slave closes fails with EIO. It owns the master and closes it at the end.
type ptyReader struct{ f *os.File }

func (r ptyReader) Read(p []byte) (int, error) {
	n, err := r.f.Read(p)
	if errors.Is(err, unix.EIO) {
		_ = r.f.Close()
		return n, io.EOF
	}
	return n, err
}

func (r ptyReader) Close() error { return r.f.Close() }

// keepOpen stops Close from hanging up the terminal: the client ends a
// terminal session with its own end-of-file key.
type keepOpen struct{ f *os.File }

func (k keepOpen) Write(p []byte) (int, error) { return k.f.Write(p) }
func (keepOpen) Close() error                  { return nil }
