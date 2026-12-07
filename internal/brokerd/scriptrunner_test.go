package brokerd

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// scriptRunner answers host commands from a table keyed by the command line
// prefix, and records every call.
type scriptRunner struct {
	mu    sync.Mutex
	calls []string
	// programs are the programs as they were named.
	programs []string
	// baseNames has the calls name each program by its base name.
	baseNames bool
	stdin     map[string][]byte
	out       map[string]string
	fail      map[string]error
	unloaded  map[string]bool
}

func (r *scriptRunner) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.programs = append(r.programs, name)
	if r.baseNames {
		// The calls name each program by its base name, whatever its directory.
		name = filepath.Base(name)
	}
	line := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, line)
	if stdin != nil {
		if r.stdin == nil {
			r.stdin = map[string][]byte{}
		}
		r.stdin[line] = append([]byte(nil), stdin...)
	}
	// launchd forgets a job once it is booted out.
	if label, ok := strings.CutPrefix(line, "launchctl bootout system/"); ok {
		if r.unloaded == nil {
			r.unloaded = map[string]bool{}
		}
		r.unloaded[label] = true
	}
	if rest, ok := strings.CutPrefix(line, "launchctl bootstrap system "); ok {
		delete(r.unloaded, strings.TrimSuffix(filepath.Base(rest), ".plist"))
	}
	if label, ok := strings.CutPrefix(line, "launchctl print system/"); ok && r.unloaded[label] {
		return nil, fmt.Errorf("%w: %w", errScript, errLaunchdNotLoaded)
	}
	for prefix, err := range r.fail {
		if strings.HasPrefix(line, prefix) {
			if strings.HasPrefix(line, "launchctl print") && !errors.Is(err, errLaunchdNotLoaded) {
				// launchctl print fails this way for a job it does not have.
				err = fmt.Errorf("%w: %w", err, errLaunchdNotLoaded)
			}
			return []byte(r.out[prefix]), err
		}
	}
	for prefix, out := range r.out {
		if strings.HasPrefix(line, prefix) {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func (r *scriptRunner) called(prefix string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (r *scriptRunner) count(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

var errScript = errors.New("scripted failure")
