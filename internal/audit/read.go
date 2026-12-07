package audit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// readSnapshot is what a reader takes from the logger under its lock: the file
// as it is, how much of it is whole lines, and the keys that open them.
type readSnapshot struct {
	info os.FileInfo
	size int64
	keys [][]byte
}

var errLogMoved = errors.New("audit: the log was rotated while it was being read")

// afterReadSnapshot is called between the snapshot and the open of a read,
// with the attempt number; tests set it to act at that point.
var afterReadSnapshot func(attempt int)

func (l *Logger) snapshot() (readSnapshot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.ensureFile(); err != nil {
		return readSnapshot{}, err
	}
	info, err := l.file.Stat()
	if err != nil {
		return readSnapshot{}, err
	}
	return readSnapshot{info: info, size: info.Size(), keys: slices.Clone(l.keys())}, nil
}

// readLog runs read over the log up to the size it had when the read began,
// through a read-only handle of its own. The logger's lock is held only for the
// snapshot, so neither a slow reader nor a large log stalls a write. Lines are
// appended whole under that lock, so the size is a line boundary. A rotation
// between the snapshot and the open is detected by the file's identity and
// retried once.
func (l *Logger) readLog(read func(io.Reader, readSnapshot) error) error {
	for attempt := 0; ; attempt++ {
		snap, err := l.snapshot()
		if err != nil {
			return err
		}
		if afterReadSnapshot != nil {
			afterReadSnapshot(attempt)
		}
		f, err := os.Open(l.path) //nolint:gosec // G304: the configured audit log
		if err != nil {
			return fmt.Errorf("audit: open log: %w", err)
		}
		info, err := f.Stat()
		if err == nil && !os.SameFile(snap.info, info) {
			err = errLogMoved
		}
		if err == nil {
			err = read(io.LimitReader(f, snap.size), snap)
		}
		_ = f.Close()
		if errors.Is(err, errLogMoved) && attempt == 0 {
			continue
		}
		return err
	}
}

// Verify checks the hash chain of the log this logger writes, with the chain
// seed it was opened with. Like Scan it reads a snapshot without the lock.
func (l *Logger) Verify(seed []byte) (ChainReport, error) {
	var report ChainReport
	err := l.readLog(func(r io.Reader, _ readSnapshot) (err error) {
		report, err = verifyChain(r, l.path, seed, nil, nil)
		return err
	})
	return report, err
}
