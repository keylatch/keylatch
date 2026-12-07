package control

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
)

func init() {
	processSID = winpeer.SIDOf
	selfSID = winpeer.Self
}

// ListenPipe creates the in-user control pipe at name (\\.\pipe\...). Its
// security descriptor grants access to the current user's SID only, so no other
// account can connect; the first-instance flag makes the call fail when
// another process already owns the name.
//
// Same-user squatting is accepted: the daemon creates a new pipe instance for
// every client, which needs the same right (FILE_CREATE_PIPE_INSTANCE, part of
// write-append access) a second same-user server would need, and the daemon
// and the client share one SID, so the DACL cannot grant one and deny the
// other. A same-user process can already read or inject into the daemon, so
// the boundary is the account, not the process.
func ListenPipe(name string) (*winpipe.Listener, error) {
	sid, err := winpeer.Self()
	if err != nil {
		return nil, fmt.Errorf("control: read the daemon's account: %w", err)
	}
	ln, err := winpipe.Listen(name, "D:P(A;;GA;;;"+sid+")")
	if err != nil {
		return nil, fmt.Errorf("control: listen on %s: %w", name, err)
	}
	return ln, nil
}

// ServePipe accepts clients on ln until ctx is done and serves those running
// under the daemon's own account SID.
func (s *Server) ServePipe(ctx context.Context, ln *winpipe.Listener) error {
	self, err := selfSID()
	if err != nil {
		return fmt.Errorf("control: read the daemon's account: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The pipe is disconnected only once the client has read the
			// reply; a bare Close discards what the client has not read yet.
			defer func() { _ = conn.CloseWhenRead(); _ = conn.Close() }()
			s.servePipeConn(ctx, conn, self)
		}()
	}
}

// replayConn serves the bytes already read from the pipe before the rest.
type replayConn struct {
	Conn
	r io.Reader
}

func (b replayConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// Write sends a reply and logs one that does not reach the pipe: the server's
// handlers do not report a failed reply, and the client then sees the pipe
// close without one.
func (b replayConn) Write(p []byte) (int, error) {
	n, err := b.Conn.Write(p)
	if err != nil {
		slog.Debug("control: a reply to a pipe client failed", "written", n, "error", err)
	}
	return n, err
}

// servePipeConn serves conn when its client runs under the SID self and
// refuses it otherwise. The SID comparison is the admission gate on Windows:
// peer.UID is only a sentinel (os.Getuid is -1 there) that lets the shared
// UID checks pass once the SID matched.
func (s *Server) servePipeConn(ctx context.Context, conn Conn, self string) {
	// Windows allows impersonating the client only after the server has read
	// from the pipe, so wait for the first bytes of the request.
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(requestTimeout))
	if _, err := br.Peek(1); err != nil {
		slog.Debug("control: a pipe client sent no request", "error", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	peer, release, err := peerOfPipe(conn)
	if err != nil {
		refusePipe(conn, err.Error())
		return
	}
	defer release()
	if peer.SID != self {
		refusePipe(conn, "the client does not run as the daemon's account")
		return
	}
	peer.UID = s.uid
	s.ServeConn(ctx, replayConn{Conn: conn, r: br}, peer)
}

func refusePipe(conn Conn, reason string) {
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = writeFrame(conn, Response{Code: CodeRefused, ExitCode: exitcode.SecurityBlock, Error: reason})
}
