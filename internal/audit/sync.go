package audit

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	// syncInterval is the longest a written event waits for an fsync.
	syncInterval = 100 * time.Millisecond
	// syncBatch is how many unsynced events trigger an fsync before the
	// interval ends.
	syncBatch = 64
)

// syncer fsyncs the log in the background: events are written before Log
// returns, and one fsync covers everything written since the last one. It
// runs until Close.
func (l *Logger) syncer() {
	defer close(l.syncDone)
	for {
		select {
		case <-l.stop:
			return
		case <-l.dirty:
		}
		timer := time.NewTimer(l.syncEvery)
		select {
		case <-l.stop:
			timer.Stop()
			return
		case <-l.full:
			timer.Stop()
		case <-timer.C:
		}
		l.syncPending()
	}
}

// markWritten counts one written event and wakes the syncer (must hold l.mu).
func (l *Logger) markWritten() {
	l.pending++
	if l.pending == 1 {
		wake(l.dirty)
	}
	if l.pending == syncBatch {
		wake(l.full)
	}
}

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// syncPending fsyncs what has been written since the last sync without
// holding l.mu, so appends are not held up by the disk. A failure puts the
// logger into its failed state.
func (l *Logger) syncPending() {
	l.mu.Lock()
	if l.failed != nil || l.file == nil || l.pending == 0 {
		l.mu.Unlock()
		return
	}
	f, hook := l.file, l.fsyncFailHook
	l.pending = 0
	l.mu.Unlock()

	err := syncFile(f, hook)
	// A file closed meanwhile was synced by whoever closed it, and that
	// caller reports its own failure.
	if err == nil || errors.Is(err, os.ErrClosed) {
		return
	}
	l.mu.Lock()
	l.fail("fsync", err)
	l.mu.Unlock()
}

// syncNow fsyncs the current file under l.mu, whatever the syncer is doing,
// so the caller knows everything written so far is on disk. A failure puts
// the logger into its failed state.
func (l *Logger) syncNow() error {
	if l.file == nil {
		return nil
	}
	if err := syncFile(l.file, l.fsyncFailHook); err != nil {
		l.fail("fsync", err)
		return l.failed
	}
	l.pending = 0
	return nil
}

func syncFile(f *os.File, hook func() error) error {
	if hook != nil {
		return hook()
	}
	return f.Sync()
}

// fail records the first write or fsync failure (must hold l.mu). Every later
// write and Ready check returns it, so the operations that depend on audit
// are refused instead of running unrecorded.
func (l *Logger) fail(op string, err error) {
	if l.failed != nil {
		return
	}
	if op == "fsync" {
		l.failed = fmt.Errorf("%w: %w: %v", ErrUnavailable, ErrAuditFsyncFailed, err)
		return
	}
	l.failed = fmt.Errorf("%w: %s %s: %v", ErrUnavailable, op, l.path, err)
}
