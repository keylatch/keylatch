//go:build windows

package brokerd

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/presence"
)

// HelloPresence verifies a Windows Hello signature against the public key an
// administrator enrolled for the requester's account. The signature covers the
// operation and the digest of the request, and each answer can be used once.
type HelloPresence struct {
	Keys DirKeys
	// Now overrides time.Now.
	Now func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
}

// Name implements PresenceMethod.
func (*HelloPresence) Name() string { return "windows-hello" }

// Verify implements PresenceMethod.
func (h *HelloPresence) Verify(_ context.Context, s Subject, action, _ string) error {
	defer clear(s.Answer)
	pub, err := h.Keys.PresenceKey(s.UID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPresenceUnavailable, err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: the enrolled Windows Hello key is not an RSA key", ErrPresenceUnavailable)
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	nonce, err := presence.VerifyHello(rsaPub, s.Answer, action, s.Digest, now())
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = map[string]time.Time{}
	}
	for k, t := range h.seen {
		if now().Sub(t) > 2*presence.HelloMaxAge {
			delete(h.seen, k)
		}
	}
	if _, dup := h.seen[string(nonce)]; dup {
		return errors.New("brokerd: this Windows Hello answer was already used")
	}
	h.seen[string(nonce)] = now()
	return nil
}

// ErrHelloRequired means the account has a Windows Hello key enrolled, so only
// a Hello gesture is accepted for it.
var ErrHelloRequired = errors.New("brokerd: this account has a Windows Hello key enrolled, so only a Windows Hello gesture is accepted")

// WindowsPresence is the Windows presence method. An account with a Windows
// Hello key enrolled by an administrator must answer with a Hello signature,
// which the client sends with the request. Any other account answers with its
// password, typed into a prompt that the system helper shows on the secure
// desktop: the request never carries a password, so a program that asks the
// person for one itself gets nothing the broker accepts.
type WindowsPresence struct {
	Prompt *PromptPresence
	Hello  *HelloPresence
}

// Name implements PresenceMethod.
func (*WindowsPresence) Name() string { return "windows-account" + PresenceBuildNote() }

// AnswerKind names the proof, for the audit log: the kind, never the content.
func (*WindowsPresence) AnswerKind(s Subject) string {
	if presence.IsHelloAnswer(s.Answer) {
		return "hello"
	}
	return "system-password-prompt"
}

// Verify implements PresenceMethod.
func (w *WindowsPresence) Verify(ctx context.Context, s Subject, action, summary string) error {
	defer clear(s.Answer)
	// A key file that cannot be read counts as enrolled: it must never turn
	// into a way back to the password.
	_, keyErr := w.Hello.Keys.PresenceKey(s.UID)
	enrolled := !errors.Is(keyErr, ErrNoPresenceKey)
	switch {
	case presence.IsHelloAnswer(s.Answer):
		return w.Hello.Verify(ctx, s, action, summary)
	case len(s.Answer) > 0:
		return fmt.Errorf("%w: the request carries an answer that is not a Windows Hello signature", ErrPresenceUnavailable)
	case enrolled:
		return ErrHelloRequired
	}
	return w.Prompt.Verify(ctx, s, action, summary)
}

// PromptPresence asks the system helper to show the secure password prompt
// and checks what was typed.
type PromptPresence struct {
	Check  *PasswordCheck
	Client *PromptClient
}

// Verify shows the prompt for s, naming the program that asked and the
// operation, in the session of the verified pipe client.
func (p *PromptPresence) Verify(ctx context.Context, s Subject, action, summary string) error {
	account, err := p.Check.Account(s.UID)
	if err != nil {
		return err
	}
	pw, err := p.Client.Ask(ctx, s.Session, account, promptLine(action, summary))
	defer clear(pw)
	if err != nil {
		return err
	}
	return p.Check.Check(s.UID, pw)
}
