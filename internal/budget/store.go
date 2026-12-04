package budget

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	logName  = "requests.log"
	lockName = "requests.lock"
	tmpGlob  = logName + ".tmp-*"

	// minCompactLines is how long the log grows before it is first rewritten.
	minCompactLines = 4096
	// compactRetry is how long a failed compaction waits before trying again.
	compactRetry = time.Minute
	// maxSkew is how far ahead of the clock a recorded request may be before
	// the record is taken for damage.
	maxSkew = time.Minute

	idBytes = 12
)

var (
	// ErrClosed is returned by a counter that has been closed.
	ErrClosed = errors.New("budget: counter is closed")
	// ErrInUse is returned by Open when another process holds the directory.
	ErrInUse = errors.New("budget: state directory is in use by another keylatch process")
)

// Options configures Open.
type Options struct {
	// Retention is how long a request stays in the log: the longest window of
	// any limit that will be checked. It must be positive.
	Retention time.Duration
	// Key names counters in the log (see DeriveCounterKey), so the log never
	// holds an actor or connection name.
	Key []byte
	// Logf receives warnings, such as unreadable records skipped at load. Nil
	// discards them.
	Logf func(format string, args ...any)
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Counter counts requests in exact sliding windows and persists every accepted
// request, so a restart does not forget them.
//
// Windows are measured on the wall clock, because the log must mean the same
// thing after a restart: a clock set back makes recorded requests last longer,
// and one set forward makes them expire early.
//
// The state is an append-only log of accepted requests, one line each, in a
// directory only its owner can use. A request is appended with one write and
// no fsync: a crash of the process loses nothing, and a loss of power may lose
// the last few requests. The log is rewritten without expired requests when it
// is opened and closed, when it has doubled since the last rewrite, and once
// per retention period, through a temporary file and an atomic rename. A
// second process cannot open the same directory while one holds it.
type Counter struct {
	mu        sync.Mutex
	dir       string
	retention time.Duration
	key       []byte
	logf      func(string, ...any)
	now       func() time.Time
	// createTemp makes the temporary file of a rewrite; tests replace it.
	createTemp func(dir, pattern string) (*os.File, error)
	// syncDir makes a rename durable; tests replace it.
	syncDir func(dir string) error

	lock *os.File
	// file is written at offset size, not in append mode, so a write that was
	// cut short can be truncated away on every platform.
	file   *os.File
	size   int64
	failed error
	closed bool

	// lines is the number of lines in the log, baseLines what it held after the
	// last rewrite.
	lines, baseLines int
	lastCompactMs    int64
	nextCompactMs    int64
	// While a rewrite writes its temporary file outside the lock, compacting is
	// set and the lines appended meanwhile are kept in pending.
	compacting   bool
	pending      []byte
	pendingLines int

	// requests holds, per limit, the unix-millisecond times of the counted
	// requests, oldest first.
	requests map[string][]int64
}

// Open opens (creating it if needed) the counter state in dir. It fails when
// the directory cannot be used or another process holds it: a gateway that
// started without its budgets would let every request through.
func Open(dir string, opts Options) (*Counter, error) {
	if opts.Retention <= 0 {
		return nil, errors.New("budget: retention must be positive")
	}
	c := &Counter{
		dir:        dir,
		retention:  opts.Retention,
		key:        opts.Key,
		logf:       opts.Logf,
		now:        opts.Now,
		createTemp: os.CreateTemp,
		syncDir:    syncDir,
		requests:   map[string][]int64{},
	}
	if c.logf == nil {
		c.logf = func(string, ...any) {}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("budget: create state directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory needs its execute bit; 0700 is owner-only
		return nil, fmt.Errorf("budget: secure state directory: %w", err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockName), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: a fixed name under the state directory
	if err != nil {
		return nil, fmt.Errorf("budget: open lock: %w", err)
	}
	held, err := lockExclusive(lock)
	if err != nil || !held {
		_ = lock.Close()
		if err != nil {
			return nil, fmt.Errorf("budget: lock %s: %w", dir, err)
		}
		return nil, fmt.Errorf("%w (%s): only one gateway may keep request budgets in one state directory", ErrInUse, dir)
	}
	c.lock = lock
	// Only the lock holder owns temporary files, so any that remain are from a
	// rewrite a crash cut short.
	if stale, _ := filepath.Glob(filepath.Join(dir, tmpGlob)); len(stale) > 0 {
		for _, f := range stale {
			_ = os.Remove(f)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return c, nil
}

// load reads the log, keeping every record it can read, and rewrites it clean.
func (c *Counter) load() error {
	path := filepath.Join(c.dir, logName)
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed name under the state directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("budget: read %s: %w", path, err)
	}
	nowMs := c.now().UnixMilli()
	cutoff := nowMs - c.retention.Milliseconds()
	latest := nowMs + maxSkew.Milliseconds()
	bad := 0
	// Only a newline-terminated line was written whole; what follows the last
	// newline is a write that was cut short.
	var complete []byte
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		complete = data[:i+1]
	}
	if len(data) > len(complete) {
		bad++
	}
	for _, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		id, ts, ok := parseRecord(line)
		if !ok || ts > latest {
			bad++
			continue
		}
		if ts > cutoff {
			c.requests[id] = append(c.requests[id], ts)
		}
	}
	for _, ts := range c.requests {
		slices.Sort(ts)
	}
	if bad > 0 {
		c.logf("budget: skipped %d unreadable record(s) in %s; the readable ones were kept", bad, path)
	}
	c.lastCompactMs = nowMs
	return c.compactLocked()
}

func parseRecord(line []byte) (id string, ts int64, ok bool) {
	sep := bytes.IndexByte(line, ' ')
	if sep != 2*idBytes || len(line) == sep+1 {
		return "", 0, false
	}
	for _, b := range line[:sep] {
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return "", 0, false
		}
	}
	ts, err := strconv.ParseInt(string(line[sep+1:]), 10, 64)
	if err != nil || ts <= 0 {
		return "", 0, false
	}
	return string(line[:sep]), ts, true
}

// idOf names a limit in the log: the key and the window, so a rule whose
// window changes starts counting afresh instead of mixing two windows.
func (c *Counter) idOf(l Limit) string {
	h := hmac.New(sha256.New, c.key)
	for _, f := range []string{l.Key.Actor, l.Key.Connection, l.Key.Rule, l.Window.String()} {
		_, _ = h.Write([]byte(strconv.Itoa(len(f)) + ":" + f))
	}
	return hex.EncodeToString(h.Sum(nil)[:idBytes])
}

// CheckAndRecord implements BudgetCounter. A failure to persist a request
// refuses it: a request that is not on disk would be forgotten by a restart.
func (c *Counter) CheckAndRecord(_ context.Context, limits ...Limit) error {
	c.mu.Lock()
	rewrite, err := c.checkLocked(limits)
	c.mu.Unlock()
	if rewrite {
		c.compact()
	}
	return err
}

func (c *Counter) checkLocked(limits []Limit) (rewrite bool, err error) {
	if c.closed {
		return false, ErrClosed
	}
	if c.failed != nil {
		return false, c.failed
	}
	nowMs := c.now().UnixMilli()

	var (
		denial *ExceededError
		ids    = make([]string, 0, len(limits))
	)
	for _, l := range limits {
		if l.Max <= 0 || l.Window < time.Millisecond {
			return false, fmt.Errorf("budget: invalid limit %d per %s", l.Max, l.Window)
		}
		if l.Window > c.retention {
			return false, fmt.Errorf("budget: window %s is longer than the %s the counter keeps requests", l.Window, c.retention)
		}
		id := c.idOf(l)
		if slices.Contains(ids, id) {
			continue
		}
		ids = append(ids, id)

		windowMs := l.Window.Milliseconds()
		s := c.requests[id]
		if i, _ := slices.BinarySearch(s, nowMs-windowMs+1); i > 0 {
			s = append(s[:0], s[i:]...)
			c.requests[id] = s
		}
		if len(s) < l.Max {
			continue
		}
		// The request that frees a slot is the one that leaves the window
		// first of those over the limit. A record from a clock that has since
		// moved can look further away than the window; never report more.
		waitMs := min(max(s[len(s)-l.Max]+windowMs-nowMs, 1), windowMs)
		secs := min(max((waitMs+999)/1000, 1), math.MaxInt64/int64(time.Second))
		if wait := time.Duration(secs) * time.Second; denial == nil || wait > denial.RetryAfter {
			denial = &ExceededError{Limit: l, RetryAfter: wait}
		}
	}
	if denial != nil {
		return false, denial
	}

	stamps := make([]int64, len(ids))
	var buf bytes.Buffer
	for i, id := range ids {
		ts := nowMs
		if s := c.requests[id]; len(s) > 0 && s[len(s)-1] > ts {
			ts = s[len(s)-1] // the clock went back; keep the log in order
		}
		stamps[i] = ts
		buf.WriteString(id + " " + strconv.FormatInt(ts, 10) + "\n")
	}
	if err := c.appendLocked(buf.Bytes()); err != nil {
		return false, err
	}
	for i, id := range ids {
		c.requests[id] = append(c.requests[id], stamps[i])
	}
	c.lines += len(ids)
	if c.compacting {
		c.pending = append(c.pending, buf.Bytes()...)
		c.pendingLines += len(ids)
	}
	return c.rewriteDueLocked(nowMs), nil
}

func (c *Counter) rewriteDueLocked(nowMs int64) bool {
	if c.compacting || nowMs < c.nextCompactMs {
		return false
	}
	return c.lines >= max(minCompactLines, 2*c.baseLines) || nowMs-c.lastCompactMs >= c.retention.Milliseconds()
}

// appendLocked writes b to the end of the log whole or not at all.
func (c *Counter) appendLocked(b []byte) error {
	if err := c.ensureFileLocked(); err != nil {
		return err
	}
	n, err := c.file.WriteAt(b, c.size)
	if err == nil && n == len(b) {
		c.size += int64(n)
		return nil
	}
	if err == nil {
		err = errors.New("short write")
	}
	// Cut the partial record off so the next one starts on a line of its own.
	if terr := c.file.Truncate(c.size); terr != nil {
		c.failed = fmt.Errorf("budget: request log is damaged and cannot be repaired: %w", errors.Join(err, terr))
		return c.failed
	}
	return fmt.Errorf("budget: record request: %w", err)
}

// ensureFileLocked opens the log for writing when it is not open.
func (c *Counter) ensureFileLocked() error {
	if c.file != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(c.dir, logName), os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: a fixed name under the state directory
	if err != nil {
		c.failed = fmt.Errorf("budget: open request log: %w", err)
		return c.failed
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		c.failed = fmt.Errorf("budget: stat request log: %w", err)
		return c.failed
	}
	c.file, c.size = f, st.Size()
	return nil
}

// snapshotLocked prunes what has left the retention period and returns the
// log a rewrite would hold.
func (c *Counter) snapshotLocked() (data []byte, lines int) {
	cutoff := c.now().UnixMilli() - c.retention.Milliseconds()
	var buf bytes.Buffer
	for id, s := range c.requests {
		i, _ := slices.BinarySearch(s, cutoff+1)
		s = s[i:]
		if len(s) == 0 {
			delete(c.requests, id)
			continue
		}
		c.requests[id] = s
		for _, ts := range s {
			buf.WriteString(id + " " + strconv.FormatInt(ts, 10) + "\n")
			lines++
		}
	}
	return buf.Bytes(), lines
}

// writeTemp writes data to a new temporary file in the state directory and
// makes it durable.
func (c *Counter) writeTemp(data []byte) (string, error) {
	tmp, err := c.createTemp(c.dir, tmpGlob)
	if err != nil {
		return "", fmt.Errorf("budget: create temporary log: %w", err)
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0o600)
	}
	if err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("budget: write temporary log: %w", err)
	}
	return name, nil
}

// swapLocked replaces the log with the temporary file, after adding to it the
// lines appended since it was written. The old log stays in place, open, when
// anything fails.
func (c *Counter) swapLocked(tmpName string, pending []byte, lines int) error {
	if len(pending) > 0 {
		f, err := os.OpenFile(tmpName, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: the temporary file just made
		if err == nil {
			_, err = f.Write(pending)
			if err == nil {
				err = f.Sync()
			}
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			_ = os.Remove(tmpName)
			return fmt.Errorf("budget: write temporary log: %w", err)
		}
	}
	// Windows cannot replace a file that is open.
	if c.file != nil {
		_ = c.file.Close()
		c.file = nil
	}
	err := os.Rename(tmpName, filepath.Join(c.dir, logName))
	if err != nil {
		_ = os.Remove(tmpName)
		return errors.Join(fmt.Errorf("budget: replace request log: %w", err), c.ensureFileLocked())
	}
	// The rename has happened. A directory that cannot be synced only leaves
	// it less durable, so say so and carry on.
	if serr := c.syncDir(c.dir); serr != nil && !errors.Is(serr, syscall.EINVAL) && !errors.Is(serr, syscall.ENOTSUP) && !errors.Is(serr, errors.ErrUnsupported) {
		c.logf("budget: sync state directory: %v", serr)
	}
	c.lines, c.baseLines = lines, lines
	c.lastCompactMs = c.now().UnixMilli()
	if oerr := c.ensureFileLocked(); oerr != nil {
		return oerr
	}
	return nil
}

// compactLocked rewrites the log under the lock; used when it is opened and
// closed, when nothing else is waiting.
func (c *Counter) compactLocked() error {
	data, lines := c.snapshotLocked()
	name, err := c.writeTemp(data)
	if err != nil {
		return errors.Join(err, c.ensureFileLocked())
	}
	return c.swapLocked(name, nil, lines)
}

// compact rewrites the log while requests carry on: the temporary file is
// written without the lock, so the lock is held only to snapshot and to swap.
// A failure is logged and retried after compactRetry; the log it leaves is
// still whole.
func (c *Counter) compact() {
	c.mu.Lock()
	// A caller that waited for the lock may find the rewrite done, or backed
	// off, by someone else.
	if c.closed || c.failed != nil || !c.rewriteDueLocked(c.now().UnixMilli()) {
		c.mu.Unlock()
		return
	}
	c.compacting, c.pending, c.pendingLines = true, nil, 0
	data, lines := c.snapshotLocked()
	c.mu.Unlock()

	name, err := c.writeTemp(data)

	c.mu.Lock()
	defer c.mu.Unlock()
	pending, pendingLines := c.pending, c.pendingLines
	c.compacting, c.pending, c.pendingLines = false, nil, 0
	if err == nil && c.closed {
		_ = os.Remove(name)
		return
	}
	if err == nil {
		err = c.swapLocked(name, pending, lines+pendingLines)
	}
	if err != nil {
		c.nextCompactMs = c.now().UnixMilli() + compactRetry.Milliseconds()
		c.logf("budget: compact request log: %v", err)
	}
}

// Close writes the compacted log and releases the directory. It is safe to
// call more than once.
func (c *Counter) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	var err error
	if c.failed == nil {
		err = c.compactLocked()
	}
	if c.file != nil {
		err = errors.Join(err, c.file.Close())
		c.file = nil
	}
	return errors.Join(err, c.lock.Close())
}
