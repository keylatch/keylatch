//go:build windows

package winpipe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

const openToEveryone = "D:(A;;GA;;;WD)"

func pipeName(t *testing.T) string {
	return fmt.Sprintf(`\\.\pipe\keylatch-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func listen(t *testing.T) (*Listener, string) {
	t.Helper()
	name := pipeName(t)
	l, err := Listen(name, openToEveryone)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, name
}

func TestEchoAndClientIdentity(t *testing.T) {
	l, name := listen(t)
	if !Exists(name) {
		t.Fatal("the pipe does not exist after Listen")
	}
	got := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- err
			return
		}
		defer c.Close()
		pid, _, err := c.ClientProcess()
		if err != nil || int(pid) != os.Getpid() {
			got <- fmt.Errorf("client process = %d, %v", pid, err)
			return
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			got <- err
			return
		}
		_, err = c.Write([]byte("echo:" + line))
		got <- err
	}()
	c, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if pid, err := c.ServerProcess(); err != nil || int(pid) != os.Getpid() {
		t.Fatalf("server process = %d, %v", pid, err)
	}
	if _, err := c.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	reply, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || reply != "echo:hello\n" {
		t.Fatalf("reply = %q, %v", reply, err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

func TestReadAndWriteDoNotBlockEachOther(t *testing.T) {
	l, name := listen(t)
	srv := make(chan *Conn, 1)
	go func() {
		c, _ := l.Accept()
		srv <- c
	}()
	c, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-srv
	defer s.Close()

	readDone := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		readDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	writeDone := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("x"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a pending read blocked a write on the same pipe")
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(s, buf); err != nil || buf[0] != 'x' {
		t.Fatalf("server read = %q, %v", buf, err)
	}
	if _, err := s.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
}

func TestDeadlineAndClose(t *testing.T) {
	l, name := listen(t)
	srv := make(chan *Conn, 1)
	go func() {
		c, _ := l.Accept()
		srv <- c
	}()
	c, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s := <-srv
	defer s.Close()

	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a read past its deadline = %v", err)
	}
	// Setting a past deadline wakes a read that is already waiting.
	_ = c.SetReadDeadline(time.Time{})
	woke := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		woke <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now())
	select {
	case err := <-woke:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a woken read = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SetReadDeadline did not wake a pending read")
	}

	// Close cancels a pending read; the peer then reads EOF.
	_ = c.SetReadDeadline(time.Time{})
	go func() {
		_, err := c.Read(make([]byte, 1))
		woke <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = c.Close()
	select {
	case err := <-woke:
		if err == nil {
			t.Fatal("a read on a closed pipe succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not cancel a pending read")
	}
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("the peer of a closed pipe = %v", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("a write on a closed pipe succeeded")
	}
}

func TestFirstInstanceCannotBeSquatted(t *testing.T) {
	l, name := listen(t)
	if _, err := Listen(name, openToEveryone); err == nil {
		t.Fatal("a second listener took over the pipe name")
	}
	_ = l.Close()
	if _, err := l.Accept(); err == nil {
		t.Fatal("Accept on a closed listener succeeded")
	}
}

func TestDialMissingPipe(t *testing.T) {
	if Exists(pipeName(t)) {
		t.Fatal("a pipe that was never created exists")
	}
	if _, err := Dial(pipeName(t), 100*time.Millisecond); err == nil {
		t.Fatal("dialing a missing pipe succeeded")
	}
}

func TestAcceptReturnsWhenClosed(t *testing.T) {
	l, _ := listen(t)
	done := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = l.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Accept succeeded after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not release Accept")
	}
}

func TestCloseWriteEndsTheStream(t *testing.T) {
	l, name := listen(t)
	srv := make(chan *Conn, 1)
	go func() {
		c, _ := l.Accept()
		srv <- c
	}()
	c, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s := <-srv
	defer s.Close()
	go func() {
		_, _ = s.Write([]byte("bye"))
		_ = s.CloseWrite()
	}()
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "bye" {
		t.Fatalf("stream = %q, %v", b, err)
	}
}

func TestSingleInstanceListenerIsBusyOnceConnected(t *testing.T) {
	name := pipeName(t)
	l, err := ListenMax(name, openToEveryone, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := Dial(name, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if other, err := Dial(name, 200*time.Millisecond); err == nil {
		_ = other.Close()
		t.Fatal("a second client reached a single-instance pipe")
	}
	if _, err := l.Accept(); err == nil {
		t.Fatal("a single-instance listener accepted twice")
	}
}

// A reply the server ends with CloseWhenRead reaches a client that reads it
// late, and the server closes as soon as the client has closed its end.
func TestCloseWhenReadKeepsTheReplyForALateReader(t *testing.T) {
	l, name := listen(t)
	for i := range 50 {
		srv := make(chan *Conn, 1)
		go func() {
			c, _ := l.Accept()
			srv <- c
		}()
		c, err := Dial(name, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		s := <-srv
		closed := make(chan time.Duration, 1)
		go func() {
			_, _ = s.Write([]byte("reply\n"))
			start := time.Now()
			_ = s.CloseWhenRead()
			closed <- time.Since(start)
		}()
		if i%10 == 0 {
			time.Sleep(200 * time.Millisecond)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || line != "reply\n" {
			t.Fatalf("round %d: reply = %q, %v", i, line, err)
		}
		_ = c.Close()
		if took := <-closed; took >= closeWait {
			t.Fatalf("round %d: the server waited %v after the client closed", i, took)
		}
	}
}

// A client that keeps its end open does not hold the server past closeWait.
func TestCloseWhenReadLetsGoOfAClientThatStays(t *testing.T) {
	l, name := listen(t)
	srv := make(chan *Conn, 1)
	go func() {
		c, _ := l.Accept()
		srv <- c
	}()
	c, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s := <-srv
	go func() { _, _ = io.Copy(io.Discard, c) }()
	start := time.Now()
	if _, err := s.Write([]byte("reply\n")); err != nil {
		t.Fatal(err)
	}
	_ = s.CloseWhenRead()
	if took := time.Since(start); took > closeWait+flushTimeout {
		t.Fatalf("the server waited %v for a client that stayed", took)
	}
}

// A server that serves each client on its own goroutine while it accepts the
// next, as the daemons do, answers every client of a run of requests. The
// server reports each step that fails, so a lost reply names the step.
func TestAcceptAnswersEveryClientInTurn(t *testing.T) {
	l, name := listen(t)
	var mu sync.Mutex
	var steps []string
	report := func(i int, format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		steps = append(steps, fmt.Sprintf("conn %d: ", i)+fmt.Sprintf(format, args...))
	}
	go func() {
		for i := 0; ; i++ {
			c, err := l.Accept()
			if err != nil {
				report(i, "accept: %v", err)
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := br.Peek(1); err != nil {
					report(i, "peek: %v", err)
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				if _, err := c.ClientSID(); err != nil {
					report(i, "client account: %v", err)
				}
				line, err := br.ReadString('\n')
				if err != nil {
					report(i, "request: %q %v", line, err)
					return
				}
				if _, err := c.Write([]byte("reply " + line)); err != nil {
					report(i, "reply: %v", err)
					return
				}
				if err := c.CloseWhenRead(); err != nil {
					report(i, "close: %v", err)
				}
			}()
		}
	}()
	for i := range 200 {
		start := time.Now()
		c, err := Dial(name, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		want := fmt.Sprintf("request %d\n", i)
		_, err = c.Write([]byte(want))
		var got string
		if err == nil {
			got, err = bufio.NewReader(c).ReadString('\n')
		}
		_ = c.Close()
		if err != nil || got != "reply "+want {
			mu.Lock()
			seen := strings.Join(steps, "\n")
			mu.Unlock()
			t.Fatalf("request %d after %v: reply %q, %v; the server saw:\n%s", i, time.Since(start), got, err, seen)
		}
	}
}

// A read that is pending while its goroutine's stack grows still gets its
// data: the kernel completes into the operation's OVERLAPPED and buffer after
// the read call has returned, so neither may move with the stack. Each round
// reads at a different stack depth, and deadline changes wake the read's wait
// while it is pending, so in some round the wait grows the stack.
func TestReadSurvivesTheStackGrowingWhileItWaits(t *testing.T) {
	l, name := listen(t)
	srv := make(chan *Conn, 1)
	go func() {
		c, _ := l.Accept()
		srv <- c
	}()
	client, err := Dial(name, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s := <-srv
	defer s.Close()
	for depth := range 300 {
		got := make(chan string, 1)
		go func() { got <- readAtDepth(s, depth) }()
		for range 3 {
			time.Sleep(time.Millisecond)
			_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
		}
		if _, err := client.Write([]byte{byte(depth)}); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-got:
			if r != string([]byte{byte(depth)}) {
				t.Fatalf("depth %d: read %q", depth, r)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("depth %d: the read never completed", depth)
		}
	}
}

// readAtDepth reads one byte into a buffer of its own after recursing depth
// frames, and returns it or the error.
func readAtDepth(c *Conn, depth int) string {
	var pad [48]byte
	if depth > 0 {
		r := readAtDepth(c, depth-1)
		pad[0] = r[0]
		return r
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err != nil {
		return "error: " + err.Error()
	}
	_ = pad
	return string(b[:])
}
