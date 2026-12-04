package redactor

import "io"

// FlushWriter is a Writer that flushes its destination after every write, so
// the bytes the Writer releases reach the reader without waiting for more
// input. The Writer still holds back only the tail that could grow into a
// match.
type FlushWriter struct {
	w     *Writer
	flush func() error
}

// NewFlushWriter returns a FlushWriter that forwards redacted output to dst and
// calls flush after each Write and at Close. A nil flush is a no-op.
func (m *Matcher) NewFlushWriter(dst io.Writer, flush func() error) *FlushWriter {
	if flush == nil {
		flush = func() error { return nil }
	}
	return &FlushWriter{w: m.NewWriter(dst), flush: flush}
}

// Write redacts p, releases every byte that can no longer become part of a
// match, and flushes.
func (f *FlushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err != nil {
		return n, err
	}
	return n, f.flush()
}

// Close releases the held-back tail, flushes and closes the Writer.
func (f *FlushWriter) Close() error {
	err := f.w.Close()
	if ferr := f.flush(); err == nil {
		err = ferr
	}
	return err
}

// Matches returns how many redacted spans have been produced so far.
func (f *FlushWriter) Matches() int { return f.w.Matches() }
