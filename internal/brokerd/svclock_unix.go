//go:build unix

package brokerd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// lockHelperWait bounds how long an enrollment waits for another one.
const lockHelperWait = 30 * time.Second

// lockedLine is what the helper prints once it holds the lock.
const lockedLine = "locked"

// startLockHelper runs a helper that takes a lock, prints lockedLine and holds
// the lock until its standard input closes. The lock file belongs to root and
// is closed to other accounts, so the helper runs as root and a user cannot
// hold it to stall enrollments; the wait is bounded, and a helper that gives
// up (lockf exits 75 on a timeout) or cannot start is an error. The returned
// function releases the lock.
func startLockHelper(ctx context.Context, name string, args ...string) (func(), error) {
	ctx, cancel := context.WithTimeout(ctx, lockHelperWait+5*time.Second)
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the broker's own fixed helper
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start the lock helper: %w", err)
	}
	type answer struct {
		line string
		err  error
	}
	first := make(chan answer, 1)
	go func() {
		l, e := bufio.NewReader(out).ReadString('\n')
		first <- answer{l, e}
	}()
	var a answer
	select {
	case a = <-first:
	case <-ctx.Done():
	}
	line, rerr := a.line, a.err
	if ctx.Err() != nil || rerr != nil || line != lockedLine+"\n" {
		_ = in.Close()
		cancel()
		_ = cmd.Wait()
		if ctx.Err() != nil || line == "" {
			return nil, fmt.Errorf("another service enrollment holds the account lock; waited %s, try again", lockHelperWait)
		}
		return nil, errors.New("the lock helper did not take the lock")
	}
	return func() {
		_ = in.Close()
		_ = cmd.Wait()
		cancel()
	}, nil
}
