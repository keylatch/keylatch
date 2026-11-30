// Package winprompt shows the Windows password prompt for a privileged
// operation on the secure desktop of the requesting user's session, from a
// process the user cannot reach.
//
// The keylatch broker service cannot do this itself: it has no privilege to put a
// process into another session or onto the Winlogon desktop. A small on-demand
// helper service running as LocalSystem does: it duplicates its own token, moves
// the copy to the requester's session, and starts a prompt program on the
// secure desktop. The prompt program hands the typed password back over a pipe
// only SYSTEM can open. No process the user runs ever sees the password.
package winprompt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// Errors of a prompt.
var (
	// ErrNoSession means the requester has no session that can show the secure
	// prompt, so nothing was shown.
	ErrNoSession = errors.New("winprompt: the requester has no interactive session that can show the secure prompt")
	// ErrTimeout means nobody answered in time.
	ErrTimeout = errors.New("winprompt: nobody answered the secure prompt in time")
	// ErrCancelled means the person closed the prompt without answering.
	ErrCancelled = errors.New("winprompt: the secure prompt was cancelled")
)

// SecureDesktop is the desktop the prompt runs on.
const SecureDesktop = `winsta0\Winlogon`

// DefaultTimeout bounds one prompt.
const DefaultTimeout = 100 * time.Second

const maxFrame = 16 << 10

// Request is what the broker asks the helper to put in front of the person.
// Session comes from the verified pipe client, never from request content.
type Request struct {
	Session uint32 `json:"session"`
	// Account is the requester's account, shown as the account whose password
	// is asked for.
	Account string `json:"account"`
	// Text names the program that asked and the operation, built by the broker.
	Text string `json:"text"`
}

// frame is the line the helper sends the prompt program.
type frame struct {
	Account string `json:"account"`
	Text    string `json:"text"`
	Seconds int    `json:"seconds"`
}

// reply is the prompt program's answer.
type reply struct {
	Password []byte `json:"password,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Process is a running prompt program.
type Process interface {
	// Kill ends the program.
	Kill() error
	// Done is closed when the program has exited.
	Done() <-chan struct{}
}

// Listener accepts the prompt program's connection.
type Listener interface {
	Accept() (net.Conn, error)
	Close() error
}

// System is what the helper needs from Windows; tests replace it.
type System interface {
	// SessionUsable reports an error unless session is an active interactive
	// session.
	SessionUsable(session uint32) error
	// Listen opens a pipe that only SYSTEM can open, with a name nobody can
	// guess, and returns the listener and the name.
	Listen() (Listener, string, error)
	// Launch starts the prompt program as SYSTEM in session on desktop, and
	// tells it which pipe to connect to.
	Launch(session uint32, desktop, pipe string) (Process, error)
}

// Helper runs prompts.
type Helper struct {
	Sys     System
	Timeout time.Duration
}

func (h *Helper) timeout() time.Duration {
	if h.Timeout > 0 {
		return h.Timeout
	}
	return DefaultTimeout
}

// Ask shows the secure prompt in the requester's session and returns the
// password typed into it. The caller clears the result.
func (h *Helper) Ask(ctx context.Context, req Request) ([]byte, error) {
	if req.Session == 0 || req.Session == ^uint32(0) {
		return nil, ErrNoSession
	}
	if err := h.Sys.SessionUsable(req.Session); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoSession, err)
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout())
	defer cancel()

	ln, pipe, err := h.Sys.Listen()
	if err != nil {
		return nil, err
	}
	defer func() { _ = ln.Close() }()
	proc, err := h.Sys.Launch(req.Session, SecureDesktop, pipe)
	if err != nil {
		return nil, fmt.Errorf("%w: the prompt could not be started on the secure desktop: %v", ErrNoSession, err)
	}
	defer func() { _ = proc.Kill() }()

	type accepted struct {
		conn net.Conn
		err  error
	}
	acc := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		acc <- accepted{c, err}
	}()
	var conn net.Conn
	select {
	case a := <-acc:
		if a.err != nil {
			return nil, a.err
		}
		conn = a.conn
	case <-proc.Done():
		return nil, fmt.Errorf("%w: the prompt program exited without answering", ErrNoSession)
	case <-ctx.Done():
		return nil, ErrTimeout
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(frame{Account: req.Account, Text: req.Text, Seconds: int(time.Until(deadlineOf(ctx)).Seconds())})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, err
	}

	raw, err := readLine(conn)
	defer clear(raw)
	if err != nil {
		// The connection's deadline is the context's, and it can fire a moment
		// before the context reports it.
		if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, ErrTimeout
		}
		return nil, fmt.Errorf("winprompt: the prompt program did not answer: %w", err)
	}
	var rep reply
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, errors.New("winprompt: the prompt program sent an unreadable answer")
	}
	switch rep.Error {
	case "":
		if len(rep.Password) == 0 {
			return nil, ErrCancelled
		}
		return rep.Password, nil
	case "cancelled":
		return nil, ErrCancelled
	case "timeout":
		return nil, ErrTimeout
	}
	return nil, fmt.Errorf("%w: %s", ErrNoSession, rep.Error)
}

func deadlineOf(ctx context.Context) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(DefaultTimeout)
}

// readLine reads one newline-terminated line of at most maxFrame bytes.
func readLine(r io.Reader) ([]byte, error) {
	var out []byte
	b := make([]byte, 1)
	for len(out) < maxFrame {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return out, nil
			}
			out = append(out, b[0])
		}
		if err != nil {
			clear(out)
			return nil, err
		}
	}
	clear(out)
	return nil, errors.New("winprompt: the line is too long")
}
