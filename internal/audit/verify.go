package audit

// Verify checks the hash chain of the log this logger writes, with the chain
// seed it was opened with, while no write is in progress.
func (l *Logger) Verify(seed []byte) (ChainReport, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return VerifyChain(l.path, seed, nil)
}
