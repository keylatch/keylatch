//go:build unix

package brokerd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
)

var host = callerkind.Result{Kind: callerkind.Host}

// fakeUnits answers for the units a test configures and records the questions.
type fakeUnits struct {
	mu    sync.Mutex
	info  map[string]UnitInfo
	err   error
	calls []string
}

func (f *fakeUnits) Inspect(_ context.Context, scope string, owner uint32, unit string) (UnitInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, scope+":"+unit)
	if f.err != nil {
		return UnitInfo{}, f.err
	}
	i, ok := f.info[unit]
	if !ok {
		return UnitInfo{}, errors.New("no such unit")
	}
	return i, nil
}

// pair returns the two ends of a connected Unix socket. Socket pairs need no
// bind, so they work where a sandbox forbids listening.
func pair(t *testing.T) (server, client *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("socket pairs are not permitted here: %v", err)
	}
	ends := make([]*net.UnixConn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		ends[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = c.Close() })
	}
	return ends[0], ends[1]
}

// chanListener hands out the server ends of socket pairs.
type chanListener struct {
	ch   chan *net.UnixConn
	once sync.Once
}

func (l *chanListener) Accept() (control.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.ch) })
	return nil
}

// serve runs the daemon on a fake listener and returns a function that sends
// one frame over a fresh connection and decodes the first reply frame.
func (h *harness) serve(t *testing.T) (call func(frame, out any), stop func()) {
	t.Helper()
	ln := &chanListener{ch: make(chan *net.UnixConn)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.srv.Serve(ctx, ln) }()
	stop = func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve returned %v", err)
		}
	}
	t.Cleanup(func() { _ = ln.Close() })
	call = func(frame, out any) {
		t.Helper()
		server, client := pair(t)
		ln.ch <- server
		b, _ := json.Marshal(frame)
		// A refusal can arrive before the request is written; the reply is what counts.
		_, _ = client.Write(append(b, '\n'))
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(client).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		if err := json.Unmarshal(line, out); err != nil {
			t.Fatalf("decode reply %q: %v", line, err)
		}
	}
	return call, stop
}
