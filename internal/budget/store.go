package budget

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	logName  = "requests.log"
	lockName = "requests.lock"

	// minCompactLines is how long the log grows before it is first rewritten.
	minCompactLines = 4096
)

// ErrClosed is returned by a counter that has been closed.
var ErrClosed = errors.New("budget: counter is closed")

// Options configures Open.
type Options struct {
	// Retention is how long a request stays in the log: the longest window of
	// any limit that will be checked. It must be positive.
	Retention time.Duration
	// Logf receives warnings, such as unreadable records skipped at load. Nil
	// discards them.
	Logf func(format string, args ...any)
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Counter counts requests in exact sliding windows and persists every accepted
// request, so a restart does not forget them.
//
// The state is an append-only log of accepted requests, one line each, in a
// directory only its owner can use. It is rewritten without expired requests
// when it is opened, closed, and whenever it has grown to twice its live size.
// A second process cannot open the same directory while one holds it.
type Counter struct {
	mu        sync.Mutex
	dir       string
	retention time.Duration
	logf      func(string, ...any)
	now       func() time.Time

	lock   *os.File
	file   *os.File
	size   int64
	lines  int
	failed error
	closed bool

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
		dir:       dir,
		retention: opts.Retention,
		logf:      opts.Logf,
		now:       opts.Now,
		requests:  map[string][]int64{},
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
	lock, err := os.OpenFile(filepath.Join(dir, lockName), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: a fixed name under the operator's state directory
	if err != nil {
		return nil, fmt.Errorf("budget: open lock: %w", err)
	}
	held, err := lockExclusive(lock)
	if err != nil || !held {
		_ = lock.Close()
		if err != nil {
			return nil, fmt.Errorf("budget: lock %s: %w", dir, err)
		}
		return nil, fmt.Errorf("budget: %s is in use by another keylatch process; only one gateway may keep request budgets in one state directory", dir)
	}
	c.lock = lock
	if err := c.load(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return c, nil
}

// load reads the log, keeping every record it can read, and rewrites it clean.
func (c *Counter) load() error {
	path := filepath.Join(c.dir, logName)
	data, err := os.ReadFile(path) //nolint:gosec // G304: a fixed name under the operator's state directory
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("budget: read %s: %w", path, err)
	}
	cutoff := c.now().UnixMilli() - c.retention.Milliseconds()
	bad := 0
	// Only a newline-terminated line was written whole; what follows the last
	// newline is a write that was cut short.
	var complete []byte
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
		complete = data[:i+1]
	}
	if tail := len(data) - len(complete); tail > 0 {
		bad++
	}
	for _, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		id, ts, ok := parseRecord(line)
		if !ok {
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

const idBytes = 12

// idOf names a limit in the log: the key and the window, so a rule whose
// window changes starts counting afresh instead of mixing two windows.
func idOf(l Limit) string {
	h := sha256.New()
	for _, f := range []string{l.Key.Actor, l.Key.Connection, l.Key.Rule, l.Window.String()} {
		_, _ = h.Write([]byte(strconv.Itoa(len(f)) + ":" + f))
	}
	return hex.EncodeToString(h.Sum(nil)[:idBytes])
}

// CheckAndRecord implements BudgetCounter. A failure to persist a request
// refuses it: a request that is not on disk would be forgotten by a restart.
func (c *Counter) CheckAndRecord(_ context.Context, limits ...Limit) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if c.failed != nil {
		return c.failed
	}
	nowMs := c.now().UnixMilli()

	var (
		denial *ExceededError
		ids    = make([]string, 0, len(limits))
	)
	for _, l := range limits {
		if l.Max <= 0 || l.Window < time.Millisecond {
			return fmt.Errorf("budget: invalid limit %d per %s", l.Max, l.Window)
		}
		id := idOf(l)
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
		// first of those over the limit.
		wait := time.Duration(s[len(s)-l.Max]+windowMs-nowMs) * time.Millisecond
		wait = max(time.Second, (wait+time.Second-1)/time.Second*time.Second)
		if denial == nil || wait > denial.RetryAfter {
			denial = &ExceededError{Limit: l, RetryAfter: wait}
		}
	}
	if denial != nil {
		return denial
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
		return err
	}
	for i, id := range ids {
		c.requests[id] = append(c.requests[id], stamps[i])
	}
	c.lines += len(ids)
	if c.lines >= minCompactLines && c.lines >= 2*c.liveLocked() {
		if err := c.compactLocked(); err != nil {
			c.logf("budget: compact request log: %v", err)
		}
	}
	return nil
}

func (c *Counter) liveLocked() int {
	n := 0
	for _, s := range c.requests {
		n += len(s)
	}
	return n
}

// appendLocked writes b to the log whole or not at all.
func (c *Counter) appendLocked(b []byte) error {
	n, err := c.file.Write(b)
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

// compactLocked rewrites the log with only the requests still inside the
// retention period, through a temporary file and a rename so a crash leaves
// either the old log or the new one.
func (c *Counter) compactLocked() error {
	cutoff := c.now().UnixMilli() - c.retention.Milliseconds()
	var buf bytes.Buffer
	lines := 0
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
	path := filepath.Join(c.dir, logName)
	tmp, err := os.CreateTemp(c.dir, logName+".tmp-*")
	if err != nil {
		return c.reopenAfter(fmt.Errorf("budget: create temporary log: %w", err))
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(buf.Bytes())
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmpName, 0o600)
	}
	if werr != nil {
		_ = os.Remove(tmpName)
		return c.reopenAfter(fmt.Errorf("budget: write temporary log: %w", werr))
	}
	// Windows cannot replace a file that is open.
	if c.file != nil {
		_ = c.file.Close()
		c.file = nil
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return c.reopenAfter(fmt.Errorf("budget: replace request log: %w", err))
	}
	c.lines = lines
	return c.reopenAfter(nil)
}

// reopenAfter reopens the log for appending, returning first when it is set.
func (c *Counter) reopenAfter(first error) error {
	f, err := os.OpenFile(filepath.Join(c.dir, logName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		c.failed = fmt.Errorf("budget: open request log: %w", err)
		return errors.Join(first, c.failed)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		c.failed = fmt.Errorf("budget: stat request log: %w", err)
		return errors.Join(first, c.failed)
	}
	c.file, c.size = f, st.Size()
	return first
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
