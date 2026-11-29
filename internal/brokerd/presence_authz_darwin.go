//go:build darwin

package brokerd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/keylatch/keylatch/internal/presence"
)

// Presence on macOS is Authorization Services, the platform's own way to ask
// the person at the console for their password or Touch ID, and it needs no
// signing. The client creates a fresh authorization and sends its externalized
// form with the request. The dialog is shown by the system in the session of
// the process that created it, and a process of the same user cannot answer
// it.
//
// The daemon runs as _keylatch and does not evaluate the right itself: a
// helper owned by root does, started on demand by launchd on a socket the
// helper's own job owns. The helper accepts connections only from the daemon's
// account, evaluates only the right the installer defined, and refuses unless
// the requester's login session can show a dialog and the account that
// authenticated is the requester's own.

// Names of the macOS presence helper.
const (
	// MacAuthzSocketName names the socket in the job's Sockets dictionary.
	MacAuthzSocketName = "Listeners"
	// MacAuthzArg0 is the name the helper's job gives the daemon binary, which
	// then runs as the helper.
	MacAuthzArg0 = "keylatch-authz-helper"
	// authzIdle is how long the helper waits for the next connection before it
	// exits; launchd starts it again on demand.
	authzIdle = 30 * time.Second

	authzMaxLine   = 4 << 10
	authzMaxPrompt = 512
	authzFormTTL   = 5 * time.Minute
)

// Errors of the macOS presence check.
var (
	// ErrAuthzTimeout means nobody answered the dialog in time.
	ErrAuthzTimeout = errors.New("brokerd: nobody answered the authorization dialog in time")
	// ErrAuthzReplayed means an authorization was offered twice.
	ErrAuthzReplayed = errors.New("brokerd: this authorization was already used")
)

type authzRequest struct {
	Form   []byte `json:"form"`
	Prompt string `json:"prompt"`
	// UID and PID name the requester the daemon identified.
	UID uint32 `json:"uid"`
	PID int    `json:"pid"`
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

// AuthzPresence asks the root helper to evaluate the presence right on the
// authorization a client sent.
type AuthzPresence struct {
	// Dial reaches the helper; nil connects to MacAuthzSocket.
	Dial func(ctx context.Context) (net.Conn, error)
	// Now overrides time.Now for the replay window.
	Now func() time.Time

	mu   sync.Mutex
	seen map[[32]byte]time.Time
}

// Name implements PresenceMethod. A test presence build says so, so it cannot
// pass for a release in `keylatch broker status` or doctor.
func (*AuthzPresence) Name() string { return "authorization-services" + PresenceBuildNote() }

// AnswerKind names what the requester sent, for the audit log.
func (*AuthzPresence) AnswerKind(s Subject) string {
	if len(s.Answer) == 0 {
		return "none"
	}
	return "authorization"
}

// Verify implements PresenceMethod with the authorization the requester sent
// along with presence.begin.
func (p *AuthzPresence) Verify(ctx context.Context, s Subject, action, summary string) error {
	return p.Check(ctx, s, s.Answer, action, summary)
}

// Check verifies that the person at the console approved action for s, using
// the externalized authorization the requester sent. The form is cleared on
// return.
func (p *AuthzPresence) Check(ctx context.Context, s Subject, form []byte, action, summary string) error {
	defer clear(form)
	if len(form) != presence.AuthorizationFormLen {
		return fmt.Errorf("%w: the request carries no authorization", ErrPresenceUnavailable)
	}
	if !p.firstUse(form) {
		return ErrAuthzReplayed
	}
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
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, err := json.Marshal(authzRequest{Form: form, Prompt: authzPrompt(action, summary), UID: s.UID, PID: s.PID})
	if err != nil {
		return err
	}
	defer clear(line)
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

// firstUse records form and reports false when it was already offered.
func (p *AuthzPresence) firstUse(form []byte) bool {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	sum := sha256.Sum256(form)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[[32]byte]time.Time{}
	}
	for k, t := range p.seen {
		if now().Sub(t) > authzFormTTL {
			delete(p.seen, k)
		}
	}
	if _, dup := p.seen[sum]; dup {
		return false
	}
	p.seen[sum] = now()
	return true
}

// authzPrompt is the text above the password field of the macOS dialog.
func authzPrompt(action, summary string) string { return promptLine(action, summary) }

// cleanPrompt makes s a single line of printable text of bounded length.
func cleanPrompt(s string) string { return singleLine(s) }

// AuthzHelper is the root-owned half. It serves one request per connection.
type AuthzHelper struct {
	// Broker is the user number of the daemon's account: the only account whose
	// connections are served.
	Broker uint32
	// Timeout bounds one dialog; PromptTimeout when zero.
	Timeout time.Duration

	// The system calls, replaced in tests.
	PeerUID    func(net.Conn) (uint32, error)
	CopyRights func(form []byte, right, prompt string, interact bool) (uid uint32, authenticated bool, err error)
	Graphics   func(pid int) (bool, error)
}

// NewAuthzHelper returns the helper for the daemon account, using the system.
func NewAuthzHelper(broker uint32) *AuthzHelper {
	return &AuthzHelper{Broker: broker, PeerUID: unixPeerUID, CopyRights: presence.CopyRights, Graphics: presence.SessionHasGraphics}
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

// Serve answers connections on ln until ctx ends. A dialog nobody answered
// leaves a call into the system that cannot be cancelled, so Serve returns
// ErrAuthzTimeout and the process exits; launchd starts a fresh helper on the
// next connection.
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
		if err := h.serveConn(conn); errors.Is(err, ErrAuthzTimeout) {
			return err
		}
	}
}

func (h *AuthzHelper) serveConn(conn net.Conn) error {
	defer conn.Close()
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
	defer clear(line)
	if err != nil {
		return nil
	}
	_ = conn.SetReadDeadline(time.Time{})
	var req authzRequest
	if json.Unmarshal(line, &req) != nil || len(req.Form) != presence.AuthorizationFormLen {
		return refuse(authzKindRefused, "the request is malformed")
	}
	defer clear(req.Form)
	graphic, err := h.Graphics(req.PID)
	if err != nil {
		return refuse(authzKindNoSession, "the login session of the requester could not be read")
	}
	if !graphic {
		return refuse(authzKindNoSession, "the requester has no login session that can show a dialog")
	}
	if h.preAuthorized(req.Form) {
		return refuse(authzKindRefused, "the authorization was granted before the dialog was shown")
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = PromptTimeout
	}
	type result struct {
		uid  uint32
		auth bool
		err  error
	}
	done := make(chan result, 1)
	form := append([]byte(nil), req.Form...)
	go func() {
		defer clear(form)
		uid, auth, err := h.CopyRights(form, MacPresenceRight, cleanPrompt(req.Prompt), true)
		done <- result{uid, auth, err}
	}()
	select {
	case r := <-done:
		switch {
		case errors.Is(r.err, presence.ErrAuthzNoSession):
			return refuse(authzKindNoSession, r.err.Error())
		case r.err != nil:
			return refuse(authzKindDeclined, r.err.Error())
		case !grantAccepted(r.auth, r.uid, req.UID):
			return refuse(authzKindRefused, "the account that authenticated is not the requester's, or the system did not say who authenticated")
		}
		reply(authzReply{OK: true})
		return nil
	case <-time.After(timeout):
		_ = refuse(authzKindTimeout, "nobody answered the dialog in time")
		return ErrAuthzTimeout
	}
}
