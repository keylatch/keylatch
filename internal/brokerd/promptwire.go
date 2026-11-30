package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/keylatch/keylatch/internal/winprompt"
)

// The Windows password prompt is owned by a system helper, not by the keylatch
// service and never by a process of the user. The service sends the helper the
// requester's session (read from the verified pipe client), the account and the
// text to show; the helper shows the prompt on the secure desktop of that
// session and sends back the typed password, which the service checks itself.

// Errors of the prompt exchange.
var (
	// ErrPromptCancelled means the person closed the prompt.
	ErrPromptCancelled = errors.New("brokerd: the password prompt was cancelled")
	// ErrPromptTimeout means nobody answered the prompt in time.
	ErrPromptTimeout = fmt.Errorf("%w: nobody answered the password prompt in time", ErrPresenceTimeout)
)

const promptMaxLine = 16 << 10

// promptRequest is the line the service sends the helper.
type promptRequest struct {
	Session uint32 `json:"session"`
	Account string `json:"account"`
	Text    string `json:"text"`
}

// promptReply is the helper's answer.
type promptReply struct {
	Password []byte `json:"password,omitempty"`
	// Kind says why there is no password: no-session, timeout, cancelled or error.
	Kind  string `json:"kind,omitempty"`
	Error string `json:"error,omitempty"`
}

// promptAsker is what the helper runs a prompt with (winprompt.Helper).
type promptAsker interface {
	Ask(ctx context.Context, req winprompt.Request) ([]byte, error)
}

// servePromptConn answers one request on conn. peerSID names the account that
// opened the pipe; anything but the keylatch broker service's SID gets no answer.
func servePromptConn(ctx context.Context, conn net.Conn, peerSID func() (string, error), want string, asker promptAsker) {
	defer func() {
		// The reply must reach the service before the pipe is disconnected,
		// which a bare Close does not wait for.
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = conn.Close()
	}()
	if sid, err := peerSID(); err != nil || sid != want {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := readPromptLine(conn)
	defer clear(line)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	var req promptRequest
	if json.Unmarshal(line, &req) != nil {
		writePromptReply(conn, promptReply{Kind: "error", Error: "the request is malformed"})
		return
	}
	pw, err := asker.Ask(ctx, winprompt.Request{Session: req.Session, Account: req.Account, Text: req.Text})
	defer clear(pw)
	rep := promptReply{Password: pw}
	switch {
	case err == nil:
	case errors.Is(err, winprompt.ErrNoSession):
		rep.Kind, rep.Error = "no-session", err.Error()
	case errors.Is(err, winprompt.ErrTimeout):
		rep.Kind, rep.Error = "timeout", err.Error()
	case errors.Is(err, winprompt.ErrCancelled):
		rep.Kind, rep.Error = "cancelled", err.Error()
	default:
		rep.Kind, rep.Error = "error", err.Error()
	}
	writePromptReply(conn, rep)
}

func writePromptReply(conn net.Conn, r promptReply) {
	b, err := json.Marshal(r) //nolint:gosec // G117: the password is the reply to the prompt, sent over the pipe the service owns
	if err != nil {
		return
	}
	defer clear(b)
	_, _ = conn.Write(append(b, '\n'))
}

func readPromptLine(r io.Reader) ([]byte, error) {
	var out []byte
	b := make([]byte, 1)
	for len(out) < promptMaxLine {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return out, nil
			}
			out = append(out, b[0])
		}
		if err != nil {
			return out, err
		}
	}
	return out, errors.New("the line is too long")
}

// PromptClient asks the helper for a password.
type PromptClient struct {
	// Dial connects to the helper's pipe, after confirming that a process of
	// the system owns it.
	Dial func(ctx context.Context) (net.Conn, error)
	// Start starts the on-demand helper service.
	Start func(ctx context.Context) error
}

// Ask shows the prompt in session and returns the typed password. The caller
// clears it. No interactive session, or no secure desktop, is "presence
// unavailable".
func (c *PromptClient) Ask(ctx context.Context, session uint32, account, text string) ([]byte, error) {
	if session == 0 {
		return nil, fmt.Errorf("%w: the requester is not in an interactive session", ErrPresenceUnavailable)
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: the secure prompt helper is not reachable: %v", ErrPresenceUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(promptRequest{Session: session, Account: account, Text: text})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPresenceUnavailable, err)
	}
	raw, err := readPromptLine(conn)
	defer clear(raw)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrPromptTimeout
		}
		return nil, fmt.Errorf("%w: the secure prompt helper did not answer: %v", ErrPresenceUnavailable, err)
	}
	var rep promptReply
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("%w: the secure prompt helper's answer is unreadable", ErrPresenceUnavailable)
	}
	switch rep.Kind {
	case "":
		if len(rep.Password) == 0 {
			return nil, ErrPromptCancelled
		}
		return rep.Password, nil
	case "no-session":
		return nil, fmt.Errorf("%w: %s", ErrPresenceUnavailable, rep.Error)
	case "timeout":
		return nil, ErrPromptTimeout
	case "cancelled":
		return nil, ErrPromptCancelled
	}
	return nil, fmt.Errorf("%w: %s", ErrPresenceUnavailable, rep.Error)
}

// connect reaches the helper, starting its service first when it is not
// running.
func (c *PromptClient) connect(ctx context.Context) (net.Conn, error) {
	if conn, err := c.Dial(ctx); err == nil {
		return conn, nil
	}
	if c.Start != nil {
		if err := c.Start(ctx); err != nil {
			return nil, err
		}
	}
	var last error
	for i := 0; i < 50; i++ {
		conn, err := c.Dial(ctx)
		if err == nil {
			return conn, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, last
}
