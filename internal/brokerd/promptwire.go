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
//
// The same helper describes processes the service may not open. The service
// names a process by its pid and creation time, and nothing else; the helper,
// which may open any process, answers with that process's account, groups,
// logon session, parent, creation time and image, or an error when the pid
// names another process now.

// Errors of the prompt exchange.
var (
	// ErrPromptCancelled means the person closed the prompt.
	ErrPromptCancelled = errors.New("brokerd: the password prompt was cancelled")
	// ErrPromptTimeout means nobody answered the prompt in time.
	ErrPromptTimeout = fmt.Errorf("%w: nobody answered the password prompt in time", ErrPresenceTimeout)
)

const promptMaxLine = 16 << 10

// promptRequest is the line the service sends the helper. Op is empty for a
// prompt and opIdentify for a process description.
type promptRequest struct {
	Op      string `json:"op,omitempty"`
	Session uint32 `json:"session,omitempty"`
	Account string `json:"account,omitempty"`
	Text    string `json:"text,omitempty"`
	PID     uint32 `json:"pid,omitempty"`
	Created uint64 `json:"created,omitempty"`
}

// opIdentify asks the helper to describe the process PID created at Created.
const opIdentify = "identify"

// ProcessIdentity is what the system helper reads about a process the service
// may not open.
type ProcessIdentity struct {
	SID     string   `json:"sid"`
	Groups  []string `json:"groups,omitempty"`
	Session uint32   `json:"session"`
	PPID    int      `json:"ppid"`
	Created uint64   `json:"created"`
	Exe     string   `json:"exe,omitempty"`
}

// processDescriber is what the helper describes a process with
// (winpeer.Describe on Windows).
type processDescriber func(pid uint32, created uint64) (ProcessIdentity, error)

// promptReply is the helper's answer.
type promptReply struct {
	Password []byte           `json:"password,omitempty"`
	Identity *ProcessIdentity `json:"identity,omitempty"`
	// Kind says why there is no password: no-session, timeout, cancelled or error.
	Kind  string `json:"kind,omitempty"`
	Error string `json:"error,omitempty"`
}

// promptAsker is what the helper runs a prompt with (winprompt.Helper).
type promptAsker interface {
	Ask(ctx context.Context, req winprompt.Request) ([]byte, error)
}

// servePromptConn answers one request on conn. peerSID names the account that
// opened the pipe; anything but the keylatch broker service's SID gets no
// answer. Windows names a pipe client only after the server has read from
// it, so the request is read first and acted on only after the check.
func servePromptConn(ctx context.Context, conn net.Conn, peerSID func() (string, error), want string, asker promptAsker, describe processDescriber) {
	defer func() {
		// The reply must reach the service before the pipe is disconnected,
		// which a bare Close does not wait for.
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = conn.Close()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := readPromptLine(conn)
	defer clear(line)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if sid, err := peerSID(); err != nil || sid != want {
		return
	}
	var req promptRequest
	if json.Unmarshal(line, &req) != nil {
		writePromptReply(conn, promptReply{Kind: "error", Error: "the request is malformed"})
		return
	}
	if req.Op == opIdentify {
		writePromptReply(conn, identifyReply(req, describe))
		return
	}
	if req.Op != "" {
		writePromptReply(conn, promptReply{Kind: "error", Error: "unknown operation"})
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

// identifyReply describes the process a request names, taking only its pid and
// creation time from the request.
func identifyReply(req promptRequest, describe processDescriber) promptReply {
	if describe == nil || req.PID == 0 || req.Created == 0 {
		return promptReply{Kind: "error", Error: "a process is named by its pid and creation time"}
	}
	id, err := describe(req.PID, req.Created)
	if err != nil {
		return promptReply{Kind: "error", Error: err.Error()}
	}
	if id.SID == "" || id.Created != req.Created {
		return promptReply{Kind: "error", Error: "the process was not described"}
	}
	return promptReply{Identity: &id}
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
	raw, err := c.exchange(ctx, promptRequest{Session: session, Account: account, Text: text})
	defer clear(raw)
	switch {
	case errors.Is(err, errHelperUnreachable):
		return nil, fmt.Errorf("%w: the secure prompt helper is not reachable: %v", ErrPresenceUnavailable, err)
	case err != nil && ctx.Err() != nil:
		return nil, ErrPromptTimeout
	case err != nil:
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

// Identify asks the helper to describe the process pid created at created.
// Any failure to reach the helper or to describe that process is an error, so
// a process that cannot be described is not identified.
func (c *PromptClient) Identify(ctx context.Context, pid uint32, created uint64) (ProcessIdentity, error) {
	raw, err := c.exchange(ctx, promptRequest{Op: opIdentify, PID: pid, Created: created})
	if err != nil {
		return ProcessIdentity{}, fmt.Errorf("brokerd: ask the system helper: %w", err)
	}
	var rep promptReply
	if err := json.Unmarshal(raw, &rep); err != nil {
		return ProcessIdentity{}, errors.New("brokerd: the system helper's answer is unreadable")
	}
	if rep.Identity == nil {
		return ProcessIdentity{}, fmt.Errorf("brokerd: the system helper did not describe process %d: %s", pid, rep.Error)
	}
	if rep.Identity.Created != created || rep.Identity.SID == "" {
		return ProcessIdentity{}, fmt.Errorf("brokerd: the system helper described another process than %d", pid)
	}
	return *rep.Identity, nil
}

// errHelperUnreachable means no connection to the helper could be made.
var errHelperUnreachable = errors.New("the helper is not reachable")

// exchange sends req to the helper and returns its answer. A helper that
// closes the connection before answering, as one stopping for being idle
// just as the request arrives does, is asked once more. The caller clears
// the answer.
func (c *PromptClient) exchange(ctx context.Context, req promptRequest) ([]byte, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')
	for attempt := 0; ; attempt++ {
		raw, answering, err := c.exchangeOnce(ctx, line)
		if err == nil || answering || attempt > 0 || ctx.Err() != nil || errors.Is(err, errHelperUnreachable) {
			return raw, err
		}
	}
}

// exchangeOnce is one request; answering reports whether the helper had
// started its answer.
func (c *PromptClient) exchangeOnce(ctx context.Context, line []byte) ([]byte, bool, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", errHelperUnreachable, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(line); err != nil {
		return nil, false, err
	}
	raw, err := readPromptLine(conn)
	if err != nil {
		answering := len(raw) > 0
		clear(raw)
		return nil, answering, err
	}
	return raw, true, nil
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
