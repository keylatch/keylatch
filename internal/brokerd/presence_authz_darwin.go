//go:build darwin

package brokerd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/presence"
)

// Presence on macOS is Authorization Services, the platform's own way to ask
// the person at the console for their password or Touch ID, and it needs no
// signing. The dialog is shown by the system, in the requester's login
// session, with text the broker wrote.
//
// The daemon runs as _keylatch and does not show the dialog itself: a helper
// owned by root does, started on demand by launchd on a socket the helper's own
// job owns. The helper accepts connections only from the daemon's account and
// refuses unless the requester's login session can show a dialog. It then
// starts a small prompt program, as root, inside that user's session
// (`launchctl asuser`). The prompt program creates its own authorization, which
// never leaves it, and evaluates the presence right on it with the broker's
// prompt text; the helper accepts the answer only when the account that
// authenticated is the requester's own.
//
// Nothing the requester holds takes part. It sends no authorization, so a
// dialog that a process of the same user has open for an authorization of its
// own, with wording of its own, cannot be taken for the person's approval of
// the broker's request: the two evaluations share nothing.

// Names of the macOS presence helper.
const (
	// MacAuthzSocketName names the socket in the job's Sockets dictionary.
	MacAuthzSocketName = "Listeners"
	// MacAuthzArg0 is the name the helper's job gives the daemon binary, which
	// then runs as the helper.
	MacAuthzArg0 = "keylatch-authz-helper"
	// MacAuthzPromptArg is the argument that makes the daemon binary run as the
	// prompt program the helper starts inside the user's session.
	MacAuthzPromptArg = "keylatch-authz-prompt"
	// authzIdle is how long the helper waits for the next connection before it
	// exits; launchd starts it again on demand.
	authzIdle = 30 * time.Second

	authzMaxLine   = 4 << 10
	authzMaxPrompt = 512
)

// Errors of the macOS presence check.
var (
	// ErrAuthzTimeout means nobody answered the dialog in time.
	ErrAuthzTimeout = fmt.Errorf("%w: nobody answered the authorization dialog in time", ErrPresenceTimeout)
)

// authzRequest is what the daemon sends the helper. UID and PID name the
// requester the daemon identified; the requester sends nothing of its own.
type authzRequest struct {
	Prompt string `json:"prompt"`
	UID    uint32 `json:"uid"`
	PID    int    `json:"pid"`
}

type authzReply struct {
	OK    bool   `json:"ok"`
	Kind  string `json:"kind,omitempty"`
	Error string `json:"error,omitempty"`
}

// Kinds of refusal in a reply.
const (
	authzKindDeclined  = "declined"
	authzKindNoSession = "no-session"
	authzKindRefused   = "refused"
	authzKindTimeout   = "timeout"
)

// AuthzPresence asks the root helper to show the presence dialog to the
// requester.
type AuthzPresence struct {
	// Dial reaches the helper; nil connects to MacAuthzSocket.
	Dial func(ctx context.Context) (net.Conn, error)
}

// Name implements PresenceMethod. A test presence build says so, so it cannot
// pass for a release in `keylatch broker status` or doctor.
func (*AuthzPresence) Name() string { return "authorization-services" + PresenceBuildNote() }

// AnswerKind names the proof, for the audit log.
func (*AuthzPresence) AnswerKind(Subject) string { return "authorization-dialog" }

// Verify implements PresenceMethod: the person at the console approves action
// for s in the system's dialog.
func (p *AuthzPresence) Verify(ctx context.Context, s Subject, action, summary string) error {
	dial := p.Dial
	if dial == nil {
		dial = func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", MacAuthzSocket)
		}
	}
	conn, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("%w: the authorization helper is not reachable: %v", ErrPresenceUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(authzRequest{Prompt: promptLine(action, summary), UID: s.UID, PID: s.PID})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("%w: %v", ErrPresenceUnavailable, err)
	}
	var rep authzReply
	if err := json.NewDecoder(io.LimitReader(conn, authzMaxLine)).Decode(&rep); err != nil {
		if ctx.Err() != nil {
			return ErrAuthzTimeout
		}
		return fmt.Errorf("%w: the authorization helper did not answer: %v", ErrPresenceUnavailable, err)
	}
	if rep.OK {
		return nil
	}
	switch rep.Kind {
	case authzKindNoSession:
		return fmt.Errorf("%w: %s", ErrPresenceUnavailable, rep.Error)
	case authzKindTimeout:
		return ErrAuthzTimeout
	}
	return fmt.Errorf("authorization refused: %s", rep.Error)
}

// AuthzHelper is the root-owned half. It serves one request per connection.
type AuthzHelper struct {
	// Broker is the user number of the daemon's account: the only account whose
	// connections are served.
	Broker uint32
	// Timeout bounds one dialog; PromptTimeout when zero.
	Timeout time.Duration

	// The system calls, replaced in tests.
	PeerUID func(net.Conn) (uint32, error)
	// Evaluate shows the dialog to uid in that user's session and returns who
	// authenticated.
	Evaluate func(ctx context.Context, uid uint32, prompt string) (who uint32, authenticated bool, err error)
	Graphics func(pid int) (bool, error)
}

// NewAuthzHelper returns the helper for the daemon account, using the system.
func NewAuthzHelper(broker uint32) *AuthzHelper {
	return &AuthzHelper{Broker: broker, PeerUID: unixPeerUID, Evaluate: evaluateInSession, Graphics: presence.SessionHasGraphics}
}

func unixPeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cred, gerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if gerr != nil {
		return 0, gerr
	}
	return cred.Uid, nil
}

// promptResult is what the prompt program prints.
type promptResult struct {
	UID           uint32 `json:"uid"`
	Authenticated bool   `json:"authenticated"`
	Kind          string `json:"kind,omitempty"`
	Error         string `json:"error,omitempty"`
}

// evaluateInSession runs the prompt program as root inside uid's session and
// reads what it prints. Killing it on timeout takes its process group with it.
func evaluateInSession(ctx context.Context, uid uint32, prompt string) (uint32, bool, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, false, err
	}
	in, err := json.Marshal(struct {
		Prompt string `json:"prompt"`
	}{prompt})
	if err != nil {
		return 0, false, err
	}
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "asuser", strconv.FormatUint(uint64(uid), 10), self, MacAuthzPromptArg) //nolint:gosec // G204: fixed tool, the daemon's own binary and a number
	cmd.Stdin = bytes.NewReader(in)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	var res promptResult
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		if err != nil {
			return 0, false, fmt.Errorf("the prompt could not be started in the user's session: %w", err)
		}
		return 0, false, errors.New("the prompt program's answer is unreadable")
	}
	switch res.Kind {
	case "":
		return res.UID, res.Authenticated, nil
	case authzKindNoSession:
		return 0, false, presence.ErrAuthzNoSession
	case authzKindDeclined:
		return 0, false, presence.ErrAuthzCancelled
	}
	return 0, false, errors.New(res.Error)
}

// evaluateRight is the system call the prompt program makes; tests replace it.
var evaluateRight = presence.Evaluate

// RunAuthzPrompt is the main of the prompt program: it reads the prompt text
// on in, evaluates the presence right on an authorization of its own, and prints
// the result on out. It runs as root inside the requesting user's session.
func RunAuthzPrompt(in io.Reader, out io.Writer) error {
	var req struct {
		Prompt string `json:"prompt"`
	}
	if err := json.NewDecoder(io.LimitReader(in, authzMaxLine)).Decode(&req); err != nil {
		return err
	}
	uid, authenticated, err := evaluateRight(MacPresenceRight, singleLine(req.Prompt), true)
	res := promptResult{UID: uid, Authenticated: authenticated}
	switch {
	case errors.Is(err, presence.ErrAuthzNoSession):
		res.Kind, res.Error = authzKindNoSession, err.Error()
	case errors.Is(err, presence.ErrAuthzCancelled):
		res.Kind, res.Error = authzKindDeclined, err.Error()
	case err != nil:
		res.Kind, res.Error = authzKindRefused, err.Error()
	}
	return json.NewEncoder(out).Encode(res)
}

// Serve answers connections on ln until ctx ends. A dialog nobody answered
// leaves a prompt program that is killed, and Serve returns ErrAuthzTimeout so
// the process exits; launchd starts a fresh helper on the next connection.
func (h *AuthzHelper) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	idle, _ := ln.(interface{ SetDeadline(time.Time) error })
	for {
		if idle != nil {
			_ = idle.SetDeadline(time.Now().Add(authzIdle))
		}
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
				return nil
			}
			return err
		}
		if err := h.serveConn(ctx, conn); errors.Is(err, ErrAuthzTimeout) {
			return err
		}
	}
}

func (h *AuthzHelper) serveConn(ctx context.Context, conn net.Conn) error {
	defer func() { _ = conn.Close() }()
	reply := func(r authzReply) { _ = json.NewEncoder(conn).Encode(r) }
	refuse := func(kind, msg string) error {
		reply(authzReply{Kind: kind, Error: msg})
		return nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if uid, err := h.PeerUID(conn); err != nil || uid != h.Broker {
		return nil // not the daemon: no answer at all
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, authzMaxLine), authzMaxLine).ReadBytes('\n')
	if err != nil {
		return nil
	}
	_ = conn.SetReadDeadline(time.Time{})
	var req authzRequest
	if json.Unmarshal(line, &req) != nil {
		return refuse(authzKindRefused, "the request is malformed")
	}
	graphic, err := h.Graphics(req.PID)
	if err != nil {
		return refuse(authzKindNoSession, "the login session of the requester could not be read")
	}
	if !graphic {
		return refuse(authzKindNoSession, "the requester has no login session that can show a dialog")
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = PromptTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	who, authenticated, err := h.Evaluate(ctx, req.UID, singleLine(req.Prompt))
	switch {
	case ctx.Err() != nil:
		_ = refuse(authzKindTimeout, "nobody answered the dialog in time")
		return ErrAuthzTimeout
	case errors.Is(err, presence.ErrAuthzNoSession):
		return refuse(authzKindNoSession, err.Error())
	case err != nil:
		return refuse(authzKindDeclined, err.Error())
	case !grantAccepted(authenticated, who, req.UID):
		return refuse(authzKindRefused, "the account that authenticated is not the requester's, or the system did not say who authenticated")
	}
	reply(authzReply{OK: true})
	return nil
}
