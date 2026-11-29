//go:build darwin && !keylatch_ci_presence

package brokerd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/presence"
)

type authzRig struct {
	p      *AuthzPresence
	h      *AuthzHelper
	served chan error
	prompt chan string
}

func newAuthzRig(t *testing.T) *authzRig {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "klz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	r := &authzRig{served: make(chan error, 1), prompt: make(chan string, 4)}
	r.h = &AuthzHelper{
		Broker:  300,
		Timeout: time.Second,
		PeerUID: func(net.Conn) (uint32, error) { return 300, nil },
		Graphics: func(int) (bool, error) {
			return true, nil
		},
		CopyRights: func(_ []byte, right, prompt string, interact bool) (uint32, bool, error) {
			if right != MacPresenceRight {
				t.Errorf("right %q", right)
			}
			if !interact {
				// A fresh authorization needs the dialog.
				return 0, false, presence.ErrAuthzNoSession
			}
			r.prompt <- prompt
			return 501, true, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { r.served <- r.h.Serve(ctx, ln) }()
	r.p = &AuthzPresence{Dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	return r
}

func form(b byte) []byte {
	f := make([]byte, presence.AuthorizationFormLen)
	for i := range f {
		f[i] = b
	}
	return f
}

func TestAuthzPresenceApprovesTheRequestersOwnAuthentication(t *testing.T) {
	r := newAuthzRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f := form(1)
	if err := r.p.Check(ctx, Subject{UID: 501, PID: 77}, f, "policy.accept", "Accept 2 policy files"); err != nil {
		t.Fatal(err)
	}
	if f[0] != 0 {
		t.Fatal("the authorization form was not cleared")
	}
	if got := <-r.prompt; !strings.Contains(got, "policy.accept") || !strings.Contains(got, "Accept 2 policy files") {
		t.Fatalf("the prompt does not name the operation: %q", got)
	}
}

func TestAuthzPresenceRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("another account authenticated", func(t *testing.T) {
		r := newAuthzRig(t)
		err := r.p.Check(ctx, Subject{UID: 502}, form(2), "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the system does not say who authenticated", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.CopyRights = func(_ []byte, _, _ string, interact bool) (uint32, bool, error) {
			if !interact {
				return 0, false, presence.ErrAuthzNoSession
			}
			return ^uint32(0), false, nil
		}
		err := r.p.Check(ctx, Subject{UID: 501}, form(8), "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("a grant that names no one = %v", err)
		}
	})
	t.Run("an authorization granted before the dialog", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.CopyRights = func([]byte, string, string, bool) (uint32, bool, error) { return 501, true, nil }
		err := r.p.Check(ctx, Subject{UID: 501}, form(9), "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("a pre-authorized authorization = %v", err)
		}
	})
	t.Run("no login session", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Graphics = func(int) (bool, error) { return false, nil }
		if err := r.p.Check(ctx, Subject{UID: 501}, form(3), "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
		select {
		case <-r.prompt:
			t.Fatal("a dialog was requested for a session that cannot show one")
		default:
		}
	})
	t.Run("declined", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.CopyRights = func([]byte, string, string, bool) (uint32, bool, error) { return 0, false, presence.ErrAuthzCancelled }
		err := r.p.Check(ctx, Subject{UID: 501}, form(4), "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not the daemon", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.PeerUID = func(net.Conn) (uint32, error) { return 501, nil }
		if err := r.p.Check(ctx, Subject{UID: 501}, form(5), "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("replayed", func(t *testing.T) {
		r := newAuthzRig(t)
		if err := r.p.Check(ctx, Subject{UID: 501}, form(6), "a", "b"); err != nil {
			t.Fatal(err)
		}
		if err := r.p.Check(ctx, Subject{UID: 501}, form(6), "a", "b"); !errors.Is(err, ErrAuthzReplayed) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("short form", func(t *testing.T) {
		r := newAuthzRig(t)
		if err := r.p.Check(ctx, Subject{UID: 501}, []byte{1}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nobody answers", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.CopyRights = func([]byte, string, string, bool) (uint32, bool, error) {
			time.Sleep(3 * time.Second)
			return 501, true, nil
		}
		if err := r.p.Check(ctx, Subject{UID: 501}, form(7), "a", "b"); !errors.Is(err, ErrAuthzTimeout) {
			t.Fatalf("got %v", err)
		}
		if err := <-r.served; !errors.Is(err, ErrAuthzTimeout) {
			t.Fatalf("the helper kept running after a dialog nobody answered: %v", err)
		}
	})
}

func TestAuthzPromptIsPlainText(t *testing.T) {
	got := authzPrompt("a\x1b[31m", "Requested by /usr/bin/x (pid 7)\nline\x00two\nApprove: fake\n"+strings.Repeat("é", 600))
	if strings.ContainsAny(got, "\x1b\x00\n") || len(got) > authzMaxPrompt || !strings.HasPrefix(got, "Requested by /usr/bin/x (pid 7) - ") {
		t.Fatalf("prompt %q", got)
	}
}
