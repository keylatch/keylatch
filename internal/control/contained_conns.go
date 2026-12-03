package control

import (
	"context"
	"net"
	"sync"
	"time"
)

// closeWait bounds how long the end of a run waits for the handlers of its
// connections, which are closed and so return at once unless one is blocked in
// something that does not take a connection's close.
const closeWait = 10 * time.Second

// dialTimeout bounds one upstream dial when the caller sets no dialer.
const dialTimeout = 15 * time.Second

// endsWith returns dial, or the default dialer, with its context cancelled when
// ctx is, so a dial under way when the run ends does not outlive it.
func endsWith(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{Timeout: dialTimeout}).DialContext
	}
	return func(c context.Context, network, addr string) (net.Conn, error) {
		c, cancel := context.WithCancel(c)
		defer cancel()
		defer context.AfterFunc(ctx, cancel)()
		return dial(c, network, addr)
	}
}

// connSet serves the connections of a contained run's egress socket and ends
// them with the run: a connection a sandboxed process left open, such as a
// tunnel or a swapped TLS session, must not outlive it.
type connSet struct {
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// serve runs handle on c until it returns, unless the set is already closed.
func (s *connSet) serve(c net.Conn, handle func(net.Conn)) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		handle(c)
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		_ = c.Close()
	}()
}

// closeAll refuses further connections, closes the open ones and waits, for no
// longer than closeWait, for their handlers to return.
func (s *connSet) closeAll() {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	drained := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(closeWait):
	}
}
