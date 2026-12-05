//go:build broker && !windows

package brokertest

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// UserProcess is a long-running command started as the unprivileged user. Its
// standard input is open until Stop, so a command that ends at the end of its
// input ends with the test.
type UserProcess struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	stdin  io.WriteCloser
	out    *bufio.Reader
	done   chan struct{}
}

// StartAsUser starts a command as the unprivileged user in dir and stops it
// when the test ends.
func (b *Broker) StartAsUser(t *testing.T, dir string, extra []string, name string, args ...string) *UserProcess {
	t.Helper()
	env := append(append([]string{}, b.UserEnv...), extra...)
	// The command is built with a context so that ownGroup may set Cancel,
	// which kills the whole process group; Stop cancels the context when the
	// command does not end by itself.
	ctx, cancel := context.WithCancel(context.Background())
	var cmd *exec.Cmd
	if b.User.self {
		// The runner account is the unprivileged user (Linux): there is no one
		// to switch to, so the command runs as it is, with the same minimal
		// environment the switched command gets.
		cmd = exec.CommandContext(ctx, name, args...)
		cmd.Dir, cmd.Env = dir, env
	} else {
		full := append([]string{"-n", "-u", b.User.Name, "-H", "env", "-i"}, env...)
		full = append(full, "sh", "-c", `cd "$1" && shift && exec "$@"`, "sh", dir, name)
		full = append(full, args...)
		cmd = exec.CommandContext(ctx, "sudo", full...)
		cmd.Env = os.Environ()
	}
	ownGroup(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stderr = testWriter{t}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s as %s: %v", name, b.User.Name, err)
	}
	p := &UserProcess{cmd: cmd, cancel: cancel, stdin: stdin, out: bufio.NewReader(stdout), done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(p.Stop)
	return p
}

// FirstLine returns the first line the command writes, or fails the test when
// there is none within the time.
func (p *UserProcess) FirstLine(t *testing.T, within time.Duration) string {
	t.Helper()
	lines := make(chan string, 1)
	go func() {
		line, _ := p.out.ReadString('\n')
		lines <- line
	}()
	select {
	case line := <-lines:
		if len(line) == 0 {
			t.Fatal("the command ended without writing a line")
		}
		return line[:len(line)-1]
	case <-time.After(within):
		t.Fatalf("the command wrote no line within %s", within)
		return ""
	}
}

// Stop closes the command's input and waits for it to end, ending it by force
// when it does not.
func (p *UserProcess) Stop() {
	_ = p.stdin.Close()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		p.cancel()
		<-p.done
	}
	p.cancel()
}

// testWriter sends a command's standard error to the test log.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}
