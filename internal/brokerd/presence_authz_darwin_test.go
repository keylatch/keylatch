//go:build darwin && !keylatch_ci_presence

package brokerd

import (
	"bytes"
	"context"
	"encoding/json"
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
	asked  chan authzAsk
}

type authzAsk struct {
	uid    uint32
	prompt string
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
	r := &authzRig{served: make(chan error, 1), asked: make(chan authzAsk, 4)}
	r.h = &AuthzHelper{
		Broker:  300,
		Timeout: time.Second,
		PeerUID: func(net.Conn) (uint32, error) { return 300, nil },
		Graphics: func(int) (bool, error) {
			return true, nil
		},
		Evaluate: func(_ context.Context, uid uint32, prompt string) (uint32, bool, error) {
			r.asked <- authzAsk{uid, prompt}
			return uid, true, nil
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

func TestAuthzPresenceShowsTheBrokersPromptToTheRequester(t *testing.T) {
	r := newAuthzRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.p.Verify(ctx, Subject{UID: 501, PID: 77}, "policy.accept", "Requested by /usr/bin/x (pid 77)\nAccept 2 policy files"); err != nil {
		t.Fatal(err)
	}
	ask := <-r.asked
	if ask.uid != 501 {
		t.Fatalf("the dialog was asked for user %d, want the requester's 501", ask.uid)
	}
	if !strings.HasPrefix(ask.prompt, "Requested by /usr/bin/x (pid 77) - policy.accept: ") || !strings.Contains(ask.prompt, "Accept 2 policy files") {
		t.Fatalf("the prompt does not name the requester and the operation: %q", ask.prompt)
	}
}

// The requester sends nothing the helper acts on but the daemon's own words: a
// request carries no authorization, so no authorization of the requester's can
// take part in the evaluation.
func TestAuthzRequestCarriesNoAuthorization(t *testing.T) {
	line, err := json.Marshal(authzRequest{Prompt: "p", UID: 1, PID: 2})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 3 {
		t.Fatalf("fields = %v", fields)
	}
	if got := (&AuthzPresence{}).AnswerKind(Subject{Answer: []byte{1}}); got != "authorization-dialog" {
		t.Fatalf("answer kind = %q", got)
	}
}

func TestAuthzPresenceRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("another account authenticated", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) { return 502, true, nil }
		err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the system does not say who authenticated", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) { return ^uint32(0), false, nil }
		err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("a grant that names no one = %v", err)
		}
	})
	t.Run("no login session", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Graphics = func(int) (bool, error) { return false, nil }
		if err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
		select {
		case <-r.asked:
			t.Fatal("a dialog was requested for a session that cannot show one")
		default:
		}
	})
	t.Run("the dialog cannot be shown in the session", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) {
			return 0, false, presence.ErrAuthzNoSession
		}
		if err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("declined", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) {
			return 0, false, presence.ErrAuthzCancelled
		}
		err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not the daemon", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.PeerUID = func(net.Conn) (uint32, error) { return 501, nil }
		if err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nobody answers", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(ctx context.Context, _ uint32, _ string) (uint32, bool, error) {
			<-ctx.Done()
			return 0, false, ctx.Err()
		}
		if err := r.p.Verify(ctx, Subject{UID: 501}, "a", "b"); !errors.Is(err, ErrAuthzTimeout) {
			t.Fatalf("got %v", err)
		}
		if err := <-r.served; !errors.Is(err, ErrAuthzTimeout) {
			t.Fatalf("the helper kept running after a dialog nobody answered: %v", err)
		}
	})
}

func TestRunAuthzPromptEvaluatesTheRightOnItsOwnAuthorization(t *testing.T) {
	prev := evaluateRight
	t.Cleanup(func() { evaluateRight = prev })
	var gotRight, gotPrompt string
	var gotInteract bool
	evaluateRight = func(right, prompt string, interact bool) (uint32, bool, error) {
		gotRight, gotPrompt, gotInteract = right, prompt, interact
		return 501, true, nil
	}
	var out bytes.Buffer
	if err := RunAuthzPrompt(strings.NewReader(`{"prompt":"Requested by x\nline two"}`), &out); err != nil {
		t.Fatal(err)
	}
	if gotRight != MacPresenceRight || !gotInteract || gotPrompt != "Requested by x line two" {
		t.Fatalf("evaluated %q with prompt %q, interact %v", gotRight, gotPrompt, gotInteract)
	}
	var res promptResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.UID != 501 || !res.Authenticated || res.Kind != "" {
		t.Fatalf("result = %+v, %v", res, err)
	}

	for name, tc := range map[string]struct {
		err  error
		kind string
	}{
		"no session": {presence.ErrAuthzNoSession, authzKindNoSession},
		"declined":   {presence.ErrAuthzCancelled, authzKindDeclined},
		"other":      {errors.New("boom"), authzKindRefused},
	} {
		evaluateRight = func(string, string, bool) (uint32, bool, error) { return 0, false, tc.err }
		out.Reset()
		if err := RunAuthzPrompt(strings.NewReader(`{"prompt":"p"}`), &out); err != nil {
			t.Fatal(err)
		}
		var r promptResult
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Kind != tc.kind {
			t.Fatalf("%s: result = %+v, %v", name, r, err)
		}
	}
}

func TestAuthzPromptIsPlainText(t *testing.T) {
	got := promptLine("a\x1b[31m", "Requested by /usr/bin/x (pid 7)\nline\x00two\nApprove: fake\n"+strings.Repeat("é", 600))
	if strings.ContainsAny(got, "\x1b\x00\n") || len(got) > authzMaxPrompt || !strings.HasPrefix(got, "Requested by /usr/bin/x (pid 7) - ") {
		t.Fatalf("prompt %q", got)
	}
}
