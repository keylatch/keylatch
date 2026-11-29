package winprompt

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeProc struct {
	once   sync.Once
	done   chan struct{}
	killed bool
	mu     sync.Mutex
}

func newFakeProc() *fakeProc { return &fakeProc{done: make(chan struct{})} }

func (p *fakeProc) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	p.exit()
	return nil
}
func (p *fakeProc) exit()                 { p.once.Do(func() { close(p.done) }) }
func (p *fakeProc) Done() <-chan struct{} { return p.done }
func (p *fakeProc) wasKilled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

type fakeListener struct {
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, errors.New("closed")
	}
}
func (l *fakeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

// fakeSystem records what the helper asked of Windows and plays the prompt
// program with prompter.
type fakeSystem struct {
	usable   error
	launch   error
	prompter Prompter // nil: the program never connects
	exitAt   bool     // the program exits at once

	ln      *fakeListener
	proc    *fakeProc
	session uint32
	desktop string
	pipe    string
}

func (s *fakeSystem) SessionUsable(uint32) error { return s.usable }
func (s *fakeSystem) Listen() (Listener, string, error) {
	s.ln = &fakeListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
	return s.ln, `\\.\pipe\fake`, nil
}

func (s *fakeSystem) Launch(session uint32, desktop, pipe string) (Process, error) {
	if s.launch != nil {
		return nil, s.launch
	}
	s.session, s.desktop, s.pipe = session, desktop, pipe
	s.proc = newFakeProc()
	switch {
	case s.exitAt:
		s.proc.exit()
	case s.prompter != nil:
		client, server := net.Pipe()
		s.ln.conns <- server
		go func() { _ = Run(func() (net.Conn, error) { return client, nil }, s.prompter) }()
	}
	return s.proc, nil
}

type fakePrompter struct {
	pw      string
	err     error
	account string
	text    string
	block   bool
}

func (f *fakePrompter) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	f.account, f.text = account, text
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.pw), nil
}

func TestAskReturnsThePasswordTypedOnTheSecureDesktopOfTheRequesterSession(t *testing.T) {
	p := &fakePrompter{pw: "hunter2"}
	sys := &fakeSystem{prompter: p}
	h := &Helper{Sys: sys, Timeout: 5 * time.Second}
	pw, err := h.Ask(context.Background(), Request{Session: 3, Account: `PC\alice`, Text: "Requested by keylatch.exe: secret.delete"})
	if err != nil || string(pw) != "hunter2" {
		t.Fatalf("Ask = %q, %v", pw, err)
	}
	if sys.session != 3 || sys.desktop != SecureDesktop || sys.pipe == "" {
		t.Fatalf("launched in session %d on %q with pipe %q", sys.session, sys.desktop, sys.pipe)
	}
	if p.account != `PC\alice` || p.text != "Requested by keylatch.exe: secret.delete" {
		t.Fatalf("the prompt showed %q for %q", p.text, p.account)
	}
	if !sys.proc.wasKilled() {
		t.Fatal("the prompt program was left running")
	}
}

func TestAskRefusesWithoutAUsableSession(t *testing.T) {
	for name, tc := range map[string]struct {
		req Request
		sys *fakeSystem
	}{
		"session 0":      {Request{Session: 0}, &fakeSystem{prompter: &fakePrompter{pw: "x"}}},
		"no session":     {Request{Session: ^uint32(0)}, &fakeSystem{prompter: &fakePrompter{pw: "x"}}},
		"not active":     {Request{Session: 4}, &fakeSystem{usable: errors.New("disconnected"), prompter: &fakePrompter{pw: "x"}}},
		"no desktop":     {Request{Session: 4}, &fakeSystem{launch: errors.New("access denied")}},
		"program exited": {Request{Session: 4}, &fakeSystem{exitAt: true}},
	} {
		t.Run(name, func(t *testing.T) {
			h := &Helper{Sys: tc.sys, Timeout: 5 * time.Second}
			if _, err := h.Ask(context.Background(), tc.req); !errors.Is(err, ErrNoSession) {
				t.Fatalf("Ask = %v, want ErrNoSession", err)
			}
		})
	}
}

func TestAskTimesOutAndKillsThePrompt(t *testing.T) {
	sys := &fakeSystem{} // the program never connects
	h := &Helper{Sys: sys, Timeout: 100 * time.Millisecond}
	start := time.Now()
	if _, err := h.Ask(context.Background(), Request{Session: 2}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Ask = %v, want ErrTimeout", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the refusal was not prompt")
	}
	if !sys.proc.wasKilled() {
		t.Fatal("the prompt program was left running")
	}

	sys = &fakeSystem{prompter: &fakePrompter{block: true}} // connected, nobody types
	h = &Helper{Sys: sys, Timeout: 100 * time.Millisecond}
	if _, err := h.Ask(context.Background(), Request{Session: 2}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("an unanswered prompt = %v, want ErrTimeout", err)
	}
}

func TestAskReportsACancelledPrompt(t *testing.T) {
	h := &Helper{Sys: &fakeSystem{prompter: &fakePrompter{err: ErrCancelled}}, Timeout: 5 * time.Second}
	if _, err := h.Ask(context.Background(), Request{Session: 2}); !errors.Is(err, ErrCancelled) {
		t.Fatalf("Ask = %v, want ErrCancelled", err)
	}
}

func TestFallbackUsesTheSecondPrompterOnlyForTheKnownErrors(t *testing.T) {
	known := errors.New("not supported here")
	use := func(err error) bool { return errors.Is(err, known) }
	second := &fakePrompter{pw: "from dialog"}

	pw, err := Fallback{Primary: &fakePrompter{err: known}, Secondary: second, UseSecondary: use}.Prompt(context.Background(), "a", "t")
	if err != nil || string(pw) != "from dialog" {
		t.Fatalf("a known error did not fall back: %q, %v", pw, err)
	}
	for _, e := range []error{ErrCancelled, context.DeadlineExceeded, errors.New("something else")} {
		second.account = ""
		if _, err := (Fallback{Primary: &fakePrompter{err: e}, Secondary: second, UseSecondary: use}).Prompt(context.Background(), "a", "t"); !errors.Is(err, e) {
			t.Fatalf("%v: got %v", e, err)
		}
		if second.account != "" {
			t.Fatalf("%v fell back to the dialog", e)
		}
	}
}
