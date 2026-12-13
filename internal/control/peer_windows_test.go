package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpeer"
	"github.com/keylatch/keylatch/internal/winpipe"
)

const foreignSID = "S-1-5-21-1-2-3-9999"

func testPipe(t *testing.T) (*winpipe.Listener, string) {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\keylatch-control-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := ListenPipe(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, name
}

// ask sends one request and returns the reply, or the read error when the
// server dropped the connection without one.
func ask(t *testing.T, name string) (Response, error) {
	t.Helper()
	c, err := winpipe.Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(c, Request{Op: "no-such-op"}); err != nil {
		return Response{}, err
	}
	var resp Response
	err = readFrame(bufio.NewReader(c), &resp, maxFrame)
	return resp, err
}

func serve(t *testing.T, ln *winpipe.Listener) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewServer(Config{}).ServePipe(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServePipe = %v", err)
		}
	})
}

func TestPeerOfPipeIdentifiesTheClient(t *testing.T) {
	ln, name := testPipe(t)
	got := make(chan Peer, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- Peer{}
			return
		}
		defer func() { _ = c.Close() }()
		// Impersonation needs a read first.
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Errorf("read: %v", err)
		}
		p, release, err := peerOfPipe(c)
		if err != nil {
			t.Errorf("peerOfPipe: %v", err)
			got <- Peer{}
			return
		}
		defer release()
		if err := p.Verify(); err != nil {
			t.Errorf("Verify: %v", err)
		}
		got <- p
	}()
	c, err := winpipe.Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	p := <-got
	self, err := winpeer.Self()
	if err != nil {
		t.Fatal(err)
	}
	if p.PID != os.Getpid() || p.SID != self || p.Start == "" || p.Exe == "" {
		t.Fatalf("peer = %+v, want pid %d sid %s", p, os.Getpid(), self)
	}
}

func TestSecondListenOnTheSameNameFails(t *testing.T) {
	_, name := testPipe(t)
	if ln, err := ListenPipe(name); err == nil {
		_ = ln.Close()
		t.Fatal("a second server took over the pipe name")
	}
}

func TestPipeDACLGrantsOnlyTheDaemonAccount(t *testing.T) {
	_, name := testPipe(t)
	sd, err := winsec.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	// The SID may read back as an SDDL alias (for example LA), so the test
	// checks the shape: a protected DACL with a single allow ACE.
	s := sd.String()
	if !strings.HasPrefix(s, "D:P") || strings.Count(s, "(A;") != 1 || strings.Count(s, "(") != 1 {
		t.Fatalf("DACL = %s, want one protected allow ACE", s)
	}
}

func TestServePipeAnswersASameUserClient(t *testing.T) {
	ln, name := testPipe(t)
	serve(t, ln)
	resp, err := ask(t, name)
	if err != nil {
		t.Fatalf("a same-user client got no reply: %v", err)
	}
	if resp.Code != CodeBadRequest {
		t.Fatalf("reply = %+v, want a bad_request answer from the server", resp)
	}
}

func TestServePipeRefusesAClientOfAnotherSID(t *testing.T) {
	ln, name := testPipe(t)
	old := selfSID
	selfSID = func() (string, error) { return foreignSID, nil }
	t.Cleanup(func() { selfSID = old })
	serve(t, ln)
	resp, err := ask(t, name)
	if err != nil || resp.Code != CodeRefused {
		t.Fatalf("reply = %+v, %v; want a refusal", resp, err)
	}
}

func TestServePipeRefusesWhenTheClientProcessCannotBeOpened(t *testing.T) {
	ln, name := testPipe(t)
	old := openProc
	openProc = func(int) (*winpeer.Proc, error) { return nil, errors.New("access denied") }
	t.Cleanup(func() { openProc = old })
	serve(t, ln)
	resp, err := ask(t, name)
	if err != nil || resp.Code != CodeRefused || !strings.Contains(resp.Error, "access denied") {
		t.Fatalf("reply = %+v, %v; want a refusal that names the cause", resp, err)
	}
}

func TestAnIdleClientDoesNotBlockOthers(t *testing.T) {
	ln, name := testPipe(t)
	serve(t, ln)
	idle, err := winpipe.Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = idle.Close() }()
	if _, err := ask(t, name); err != nil {
		t.Fatalf("a client behind an idle one got no reply: %v", err)
	}
}

// TestHelperPipeClient is the child of TestVerifyFailsAfterTheClientExits: it
// connects, sends a byte and waits to be killed.
func TestHelperPipeClient(t *testing.T) {
	name := os.Getenv("KEYLATCH_TEST_PIPE")
	if name == "" {
		t.Skip("helper process only")
	}
	c, err := winpipe.Dial(name, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("\n"))
	time.Sleep(time.Minute)
}

func TestVerifyFailsAfterTheClientExits(t *testing.T) {
	ln, name := testPipe(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperPipeClient$")
	cmd.Env = append(os.Environ(), "KEYLATCH_TEST_PIPE="+name)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	p, release, err := peerOfPipe(c)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if p.PID != cmd.Process.Pid {
		t.Fatalf("peer pid = %d, want the child %d", p.PID, cmd.Process.Pid)
	}
	if err := p.Verify(); err != nil {
		t.Fatalf("Verify while the client lives: %v", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err := p.Verify(); err == nil {
		t.Fatal("Verify passed after the client exited")
	}
}

func TestDialPipeRefusesAServerOfAnotherAccount(t *testing.T) {
	_, name := testPipe(t)
	old := selfSID
	selfSID = func() (string, error) { return foreignSID, nil }
	t.Cleanup(func() { selfSID = old })
	c := &Client{socket: name}
	if conn, err := c.dialPipe(); err == nil {
		_ = conn.Close()
		t.Fatal("dialed a pipe served by another SID")
	}
}

func TestDialPipeAcceptsAServerOfThisAccount(t *testing.T) {
	_, name := testPipe(t)
	c := &Client{socket: name}
	conn, err := c.dialPipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// Every client of a run of requests gets its reply: the server disconnects
// only after the client has read it. A failure shows what the server logged.
func TestServePipeAnswersEveryClient(t *testing.T) {
	var log lockedLog
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	ln, name := testPipe(t)
	serve(t, ln)
	for i := range 200 {
		start := time.Now()
		resp, err := ask(t, name)
		if err != nil {
			t.Fatalf("request %d got no reply after %v: %v\nserver log:\n%s", i, time.Since(start), err, log.String())
		}
		if resp.Code != CodeBadRequest {
			t.Fatalf("request %d: reply = %+v, want a bad_request answer", i, resp)
		}
	}
}

// lockedLog collects the server's log lines across its goroutines.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
