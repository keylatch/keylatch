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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/presence"
)

type authzRig struct {
	p      *AuthzPresence
	h      *AuthzHelper
	sock   string
	served chan error
	start  sync.Once
	asked  chan authzAsk
	calls  atomic.Int32
	mu     sync.Mutex
	clock  time.Time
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
	r := &authzRig{served: make(chan error, 1), asked: make(chan authzAsk, 16), sock: sock, clock: time.Unix(1_800_000_000, 0)}
	r.h = &AuthzHelper{
		Broker:  300,
		Timeout: time.Second,
		PeerUID: func(net.Conn) (uint32, error) { return 300, nil },
		Graphics: func(int, uint32) (bool, error) {
			return true, nil
		},
		Evaluate: func(_ context.Context, uid uint32, prompt string) (uint32, bool, error) {
			r.calls.Add(1)
			r.asked <- authzAsk{uid, prompt}
			return uid, true, nil
		},
		Now: func() time.Time {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.clock
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// The helper starts serving on the first dial, so a test's changes to it
	// before it asks are in place before the helper reads them.
	r.p = &AuthzPresence{Dial: func(dctx context.Context) (net.Conn, error) {
		r.start.Do(func() { go func() { r.served <- r.h.Serve(ctx, ln) }() })
		return (&net.Dialer{}).DialContext(dctx, "unix", sock)
	}}
	return r
}

func (r *authzRig) advance(d time.Duration) {
	r.mu.Lock()
	r.clock = r.clock.Add(d)
	r.mu.Unlock()
}

func TestAuthzPresenceShowsTheBrokersPromptToTheRequester(t *testing.T) {
	r := newAuthzRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.p.Verify(ctx, Subject{UID: 501, PID: 77, PIDVersion: 7}, "policy.accept", "Requested by /usr/bin/x (pid 77)\nAccept 2 policy files"); err != nil {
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
	line, err := json.Marshal(authzRequest{Prompt: "p", UID: 1, PID: 2, PIDVersion: 3})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 {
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
		err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the system does not say who authenticated", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) { return ^uint32(0), false, nil }
		err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("a grant that names no one = %v", err)
		}
	})
	t.Run("the requester's pid version reaches the session probe", func(t *testing.T) {
		r := newAuthzRig(t)
		var gotPID int
		var gotVersion uint32
		r.h.Graphics = func(pid int, version uint32) (bool, error) {
			gotPID, gotVersion = pid, version
			return true, nil
		}
		if err := r.p.Verify(ctx, Subject{UID: 501, PID: 77, PIDVersion: 9}, "a", "b"); err != nil {
			t.Fatal(err)
		}
		if gotPID != 77 || gotVersion != 9 {
			t.Fatalf("probe asked about pid %d version %d, want 77 and 9", gotPID, gotVersion)
		}
	})
	t.Run("a pid version that no longer matches", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Graphics = func(_ int, version uint32) (bool, error) {
			if version != 9 {
				return false, errors.New("the pid was reused")
			}
			return true, nil
		}
		if err := r.p.Verify(ctx, Subject{UID: 501, PID: 77, PIDVersion: 8}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
		if r.calls.Load() != 0 {
			t.Fatal("a dialog was requested for a recycled pid")
		}
	})
	t.Run("a request without a pid version", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Graphics = func(int, uint32) (bool, error) {
			t.Error("the session probe ran without a pid version")
			return true, nil
		}
		if err := r.p.Verify(ctx, Subject{UID: 501, PID: 77}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
		if r.calls.Load() != 0 {
			t.Fatal("a dialog was requested for an unidentified requester")
		}
	})
	t.Run("no login session", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Graphics = func(int, uint32) (bool, error) { return false, nil }
		if err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
		if r.calls.Load() != 0 {
			t.Fatal("a dialog was requested for a session that cannot show one")
		}
	})
	t.Run("the dialog cannot be shown in the session", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) {
			return 0, false, presence.ErrAuthzNoSession
		}
		if err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("declined", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) {
			return 0, false, presence.ErrAuthzCancelled
		}
		err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b")
		if err == nil || errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not the daemon", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.PeerUID = func(net.Conn) (uint32, error) { return 501, nil }
		if err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("the live right is not the installed one", func(t *testing.T) {
		r := newAuthzRig(t)
		r.h.RightProblem = errors.New("the right dev.keylatch.presence has class = rule, not the user the installer sets")
		err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b")
		if !errors.Is(err, ErrPresenceUnavailable) || !strings.Contains(err.Error(), "keylatch setup broker") {
			t.Fatalf("got %v", err)
		}
		if r.calls.Load() != 0 {
			t.Fatal("a dialog was shown although the right was changed")
		}
	})
}

// Only the person's own refusal counts as a decline. A prompt that could not be
// started, an unreadable answer or an unknown status is unavailable, so a
// failure someone provokes cannot lock the human out.
func TestOnlyARefusalByThePersonIsADecline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for name, evalErr := range map[string]error{
		"the prompt could not start":  errors.New("the prompt could not be started in the user's session: exit status 113"),
		"an unreadable answer":        errors.New("the prompt program's answer is unreadable"),
		"an unknown status":           errors.New("presence: Authorization Services returned -60008"),
		"the prompt reported failure": errors.New("something else"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newAuthzRig(t)
			r.h.Evaluate = func(context.Context, uint32, string) (uint32, bool, error) { return 0, false, evalErr }
			if err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
				t.Fatalf("got %v, want presence unavailable", err)
			}
		})
	}
}

// A dialog nobody answers ends in a timeout, is not a refusal by the person,
// and does not stop the helper: the prompt program is killed with the dialog.
func TestAuthzUnansweredDialogTimesOutAndTheHelperKeepsServing(t *testing.T) {
	r := newAuthzRig(t)
	r.h.Timeout = 100 * time.Millisecond
	r.h.Evaluate = func(ctx context.Context, _ uint32, _ string) (uint32, bool, error) {
		<-ctx.Done()
		return 0, false, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.p.Verify(ctx, Subject{UID: 501, PIDVersion: 7}, "a", "b"); !errors.Is(err, ErrAuthzTimeout) || !errors.Is(err, ErrPresenceTimeout) {
		t.Fatalf("got %v", err)
	}
	select {
	case err := <-r.served:
		t.Fatalf("the helper stopped after a dialog nobody answered: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

// After three prompts in a row that nobody answered, the requester gets no
// prompt at all for five minutes; an answered prompt starts the count again.
func TestAuthzCooldownAfterUnansweredPrompts(t *testing.T) {
	r := newAuthzRig(t)
	r.h.Timeout = 50 * time.Millisecond
	var answer atomic.Bool
	r.h.Evaluate = func(ctx context.Context, uid uint32, _ string) (uint32, bool, error) {
		r.calls.Add(1)
		if answer.Load() {
			return uid, true, nil
		}
		<-ctx.Done()
		return 0, false, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := Subject{UID: 501, PIDVersion: 7}
	for i := 0; i < authzUnansweredAfter; i++ {
		if err := r.p.Verify(ctx, s, "a", "b"); !errors.Is(err, ErrAuthzTimeout) {
			t.Fatalf("prompt %d: %v", i, err)
		}
	}
	before := r.calls.Load()
	if err := r.p.Verify(ctx, s, "a", "b"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("during the cooldown: %v", err)
	}
	if r.calls.Load() != before {
		t.Fatal("a dialog was shown during the cooldown")
	}
	// Another user is not in it.
	answer.Store(true)
	if err := r.p.Verify(ctx, Subject{UID: 502, PIDVersion: 7}, "a", "b"); err != nil {
		t.Fatalf("another user: %v", err)
	}
	// The helper keeps the count while it sits idle.
	if !r.h.anyCooling() {
		t.Fatal("the cooldown is not remembered")
	}
	r.advance(authzCooldown + time.Second)
	if err := r.p.Verify(ctx, s, "a", "b"); err != nil {
		t.Fatalf("after the cooldown: %v", err)
	}
	if r.h.anyCooling() {
		t.Fatal("a cooldown outlived its end")
	}
}

// A daemon that gave up takes the dialog down and costs the person nothing but
// a count: the evaluation's context ends when the connection does.
func TestAuthzHelperTakesTheDialogDownWhenTheDaemonHangsUp(t *testing.T) {
	r := newAuthzRig(t)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	r.h.Timeout = 30 * time.Second
	r.h.Evaluate = func(ctx context.Context, _ uint32, _ string) (uint32, bool, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return 0, false, ctx.Err()
	}
	conn, err := r.p.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	line, _ := json.Marshal(authzRequest{Prompt: "p", UID: 501, PID: 1, PIDVersion: 7})
	if _, err := conn.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the dialog was never requested")
	}
	_ = conn.Close()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the dialog stayed up after the daemon hung up")
	}
}

func TestConnAliveSeesAHungUpPeer(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	if !connAlive(a) {
		t.Fatal("a quiet open connection was taken for a closed one")
	}
	_ = b.Close()
	if connAlive(a) {
		t.Fatal("a closed connection was taken for an open one")
	}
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
