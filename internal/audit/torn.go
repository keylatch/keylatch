package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
)

// tornSuffix names the file that keeps the bytes of an incomplete last line.
const tornSuffix = ".torn"

// trimTornTail removes an incomplete last line from the log at path. A write
// that failed part way (a full disk, an I/O error) leaves bytes with no
// closing newline; that event was never acknowledged, and the chain cannot
// continue after it. The bytes are appended to path+".torn" before the log is
// cut back to its last complete line, so nothing is discarded unseen.
func trimTornTail(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: path is the configured audit log
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: open log to check its last line: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("audit: check last line: %w", err)
	}
	size := info.Size()
	if size == 0 {
		return nil
	}
	keep, err := lastLineEnd(f, size)
	if err != nil {
		return fmt.Errorf("audit: check last line: %w", err)
	}
	if keep == size {
		return nil
	}

	fragment := make([]byte, size-keep)
	if _, err := f.ReadAt(fragment, keep); err != nil {
		return fmt.Errorf("audit: read incomplete last line: %w", err)
	}
	if err := saveTorn(path+tornSuffix, fragment); err != nil {
		return err
	}
	if err := f.Truncate(keep); err != nil {
		return fmt.Errorf("audit: remove incomplete last line: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("audit: remove incomplete last line: %w", err)
	}
	slog.Warn("audit: removed an incomplete last line left by a failed write",
		"path", path, "bytes", len(fragment), "saved_to", path+tornSuffix)
	return nil
}

// lastLineEnd returns the offset just past the last newline in f, or 0 when
// there is none.
func lastLineEnd(f *os.File, size int64) (int64, error) {
	const chunk = 4096
	buf := make([]byte, chunk)
	for end := size; end > 0; {
		start := max(end-chunk, 0)
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}

func saveTorn(path string, fragment []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: a sibling of the configured audit log
	if err != nil {
		return fmt.Errorf("audit: keep incomplete last line: %w", err)
	}
	_, werr := f.Write(append(fragment, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return fmt.Errorf("audit: keep incomplete last line: %w", err)
	}
	return nil
}
