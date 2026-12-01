package brokerd

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/winprompt"
)

type fakeAsker struct {
	pw   string
	err  error
	got  winprompt.Request
	asks int
}

func (f *fakeAsker) Ask(_ context.Context, req winprompt.Request) ([]byte, error) {
	f.asks++
	f.got = req
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.pw), nil
}

const serviceSID = "S-1-5-80-1"

// helperClient returns a PromptClient whose pipe is served by servePromptConn
// for a peer with the given SID.
func helperClient(t *testing.T, asker promptAsker, peer string) *PromptClient {
	t.Helper()
	return &PromptClient{Dial: func(ctx context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go servePromptConn(ctx, server, func() (string, error) { return peer, nil }, serviceSID, asker, nil)
		return client, nil
	}}
}

// describingClient is helperClient with a describer for process requests.
func describingClient(t *testing.T, peer string, describe processDescriber) *PromptClient {
	t.Helper()
	return &PromptClient{Dial: func(ctx context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go servePromptConn(ctx, server, func() (string, error) { return peer, nil }, serviceSID, &fakeAsker{}, describe)
		return client, nil
	}}
}

// The helper describes a process named by pid and creation time, and only
// for the broker service; a description of another process is refused.
func TestPromptClientIdentifiesAProcessThroughTheHelper(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var asked []describedKey
	describe := func(pid uint32, created uint64) (ProcessIdentity, error) {
		asked = append(asked, describedKey{int(pid), created})
		return ProcessIdentity{SID: "S-1-5-21-1-2-3-1001", Session: 2, PPID: 100, Created: created, Exe: `C:\\x.exe`}, nil
	}
	got, err := describingClient(t, serviceSID, describe).Identify(ctx, 4242, 133700000000000000)
	if err != nil || got.SID != "S-1-5-21-1-2-3-1001" || got.Session != 2 || got.PPID != 100 || got.Created != 133700000000000000 {
		t.Fatalf("Identify = %+v, %v", got, err)
	}
	if len(asked) != 1 || asked[0] != (describedKey{4242, 133700000000000000}) {
		t.Fatalf("the helper was asked %v", asked)
	}

	// A pid that names another process now is not described.
	gone := func(uint32, uint64) (ProcessIdentity, error) {
		return ProcessIdentity{}, errors.New("the pid names another process now")
	}
	if _, err := describingClient(t, serviceSID, gone).Identify(ctx, 4242, 1); err == nil {
		t.Fatal("a reused pid was described")
	}
	// A description of another creation time is not taken.
	other := func(_ uint32, created uint64) (ProcessIdentity, error) {
		return ProcessIdentity{SID: "S-1-5-21-1-2-3-1001", Session: 2, Created: created + 1}, nil
	}
	if _, err := describingClient(t, serviceSID, other).Identify(ctx, 4242, 1); err == nil {
		t.Fatal("a description of another process was taken")
	}
	// Anyone but the broker service gets no answer.
	if _, err := describingClient(t, "S-1-5-21-1-2-3-1001", describe).Identify(ctx, 4242, 1); err == nil {
		t.Fatal("the helper described a process for a user")
	}
	// A helper without a describer, and a request without a creation time,
	// describe nothing.
	if _, err := describingClient(t, serviceSID, nil).Identify(ctx, 4242, 1); err == nil {
		t.Fatal("a helper without a describer described a process")
	}
	if _, err := describingClient(t, serviceSID, describe).Identify(ctx, 4242, 0); err == nil {
		t.Fatal("a process was described without its creation time")
	}
}

// A helper that closes a connection without answering, as one stopping for
// being idle just as the request arrives does, is asked once more; one that
// never answers is not asked a third time.
func TestPromptClientAsksAgainWhenTheHelperDropsTheRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	describe := func(_ uint32, created uint64) (ProcessIdentity, error) {
		return ProcessIdentity{SID: "S-1-5-21-1-2-3-1001", Session: 2, Created: created}, nil
	}
	dials := 0
	c := &PromptClient{Dial: func(ctx context.Context) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		if dials == 1 {
			go func() {
				_, _ = readPromptLine(server)
				_ = server.Close()
			}()
			return client, nil
		}
		go servePromptConn(ctx, server, func() (string, error) { return serviceSID, nil }, serviceSID, &fakeAsker{}, describe)
		return client, nil
	}}
	if got, err := c.Identify(ctx, 4242, 7); err != nil || got.Created != 7 || dials != 2 {
		t.Fatalf("Identify = %+v, %v after %d dials", got, err, dials)
	}

	dials = 0
	dropping := &PromptClient{Dial: func(context.Context) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		go func() {
			_, _ = readPromptLine(server)
			_ = server.Close()
		}()
		return client, nil
	}}
	if _, err := dropping.Identify(ctx, 4242, 7); err == nil || dials != 2 {
		t.Fatalf("a helper that never answers = %v after %d dials", err, dials)
	}
}

func TestPromptClientReturnsThePasswordTheHelperCollected(t *testing.T) {
	a := &fakeAsker{pw: "hunter2"}
	c := helperClient(t, a, serviceSID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pw, err := c.Ask(ctx, 3, `PC\alice`, "Requested by keylatch.exe: secret.delete")
	if err != nil || string(pw) != "hunter2" {
		t.Fatalf("Ask = %q, %v", pw, err)
	}
	if a.got.Session != 3 || a.got.Account != `PC\alice` || a.got.Text != "Requested by keylatch.exe: secret.delete" {
		t.Fatalf("the helper was asked %+v", a.got)
	}
}

func TestPromptClientRefusesWhenThereIsNoSessionOrNoAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	a := &fakeAsker{pw: "x"}
	if _, err := helperClient(t, a, serviceSID).Ask(ctx, 0, "a", "t"); !errors.Is(err, ErrPresenceUnavailable) || a.asks != 0 {
		t.Fatalf("session 0 = %v (helper asked %d times)", err, a.asks)
	}
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"no secure desktop": {winprompt.ErrNoSession, ErrPresenceUnavailable},
		"cancelled":         {winprompt.ErrCancelled, ErrPromptCancelled},
		"timeout":           {winprompt.ErrTimeout, ErrPromptTimeout},
		"other failure":     {errors.New("boom"), ErrPresenceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := helperClient(t, &fakeAsker{err: tc.err}, serviceSID).Ask(ctx, 2, "a", "t"); !errors.Is(err, tc.want) {
				t.Fatalf("Ask = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestHelperIgnoresAnyoneButTheKeylatchService(t *testing.T) {
	a := &fakeAsker{pw: "x"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := helperClient(t, a, "S-1-5-21-1-2-3-1001").Ask(ctx, 2, "a", "t"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("another account's connection = %v", err)
	}
	if a.asks != 0 {
		t.Fatal("the helper showed a prompt for a client that is not the keylatch broker service")
	}
}

func TestPromptClientStartsTheHelperWhenItIsNotRunning(t *testing.T) {
	started, dials := 0, 0
	a := &fakeAsker{pw: "pw"}
	c := &PromptClient{
		Start: func(context.Context) error { started++; return nil },
		Dial: func(ctx context.Context) (net.Conn, error) {
			dials++
			if started == 0 {
				return nil, errors.New("pipe not found")
			}
			client, server := net.Pipe()
			go servePromptConn(ctx, server, func() (string, error) { return serviceSID, nil }, serviceSID, a, nil)
			return client, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if pw, err := c.Ask(ctx, 2, "a", "t"); err != nil || string(pw) != "pw" {
		t.Fatalf("Ask = %q, %v", pw, err)
	}
	if started != 1 || dials < 2 {
		t.Fatalf("started %d times after %d dials", started, dials)
	}
}
