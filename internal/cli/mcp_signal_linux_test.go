//go:build linux

package cli

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const ccMCPHelperEnv = "KEYLATCH_TEST_MCP_HELPER"

// TestCCMCPHelperProcess is the child half of the signal tests below. It only
// runs when re-executed by ccStartMCPHelper; the SIGTERM is delivered to this
// child, never to the test binary that drives it.
func TestCCMCPHelperProcess(t *testing.T) {
	mode := os.Getenv(ccMCPHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	realIn := os.Stdin
	ccEnv(t)
	if _, stderr, err := ccRun(t, "", "gateway", "init"); err != nil {
		t.Fatalf("initialize gateway: %v (%s)", err, stderr)
	}
	// The parent keeps the pipe open so the stdio server blocks until SIGTERM.
	os.Stdin = realIn
	args := []string{"mcp"}
	if mode == "port" {
		args = append(args, "--port", "17999")
	}
	_, errOut, err := ccRun(t, "", args...)
	if err != nil {
		t.Fatalf("mcp returned %v (%s)", err, errOut)
	}
	if mode == "stdio" && errOut != "" {
		t.Fatalf("clean shutdown wrote to command stderr: %q", errOut)
	}
}

type ccMCPHelper struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *bytes.Buffer
	ready  chan struct{}
	done   chan error
}

// ccStartMCPHelper re-executes the test binary in mode. ready closes once the
// child has logged marker on its stderr.
func ccStartMCPHelper(t *testing.T, mode, marker string, extraEnv ...string) *ccMCPHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCCMCPHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(), append([]string{ccMCPHelperEnv + "=" + mode}, extraEnv...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	h := &ccMCPHelper{cmd: cmd, stdin: stdin, stderr: &bytes.Buffer{}, ready: make(chan struct{}), done: make(chan error, 1)}
	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		sc := bufio.NewScanner(stderrPipe)
		closed := false
		for sc.Scan() {
			h.stderr.WriteString(sc.Text() + "\n")
			if marker != "" && !closed && strings.Contains(sc.Text(), marker) {
				close(h.ready)
				closed = true
			}
		}
	}()
	go func() {
		<-scanned
		h.done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
	})
	return h
}

// ccWaitExit waits for the helper to exit and fails unless it exits cleanly.
func ccWaitExit(t *testing.T, h *ccMCPHelper) {
	t.Helper()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("helper did not exit cleanly after SIGTERM: %v\n%s", err, h.stderr.String())
		}
	case <-time.After(15 * time.Second):
		_ = h.cmd.Process.Kill()
		t.Fatalf("helper still running 15s after SIGTERM\n%s", h.stderr.String())
	}
}

func ccWaitFor(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestCCMCP_StdioStopsCleanlyOnSIGTERM(t *testing.T) {
	h := ccStartMCPHelper(t, "stdio", "keylatch mcp ready")
	ccWaitFor(t, "mcp ready marker", func() bool {
		select {
		case <-h.ready:
			return true
		case err := <-h.done:
			t.Fatalf("helper exited before ready: %v\n%s", err, h.stderr.String())
			return false
		default:
			return false
		}
	})
	if err := h.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal helper: %v", err)
	}
	ccWaitExit(t, h)
}

// ccShortDir returns a directory whose unix socket path fits in sun_path
// (108 bytes) even when the test temp dir is deeply nested.
func ccShortDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if len(filepath.Join(dir, "keylatch", "mcp.sock")) < 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "klmcp")
	if err != nil {
		t.Fatalf("short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func TestCCMCP_PortListensOnUnixSocketUntilSIGTERM(t *testing.T) {
	runtimeDir := ccShortDir(t)
	sock := filepath.Join(runtimeDir, "keylatch", "mcp.sock")
	h := ccStartMCPHelper(t, "port", "", "XDG_RUNTIME_DIR="+runtimeDir)

	ccWaitFor(t, "unix socket", func() bool {
		select {
		case err := <-h.done:
			t.Fatalf("helper exited before listening: %v\n%s", err, h.stderr.String())
		default:
		}
		_, err := os.Stat(sock)
		return err == nil
	})
	if err := h.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal helper: %v", err)
	}
	// The accept loop only observes cancellation between connections, so keep
	// dialling after the signal until the command has returned.
	stop := make(chan struct{})
	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if conn, err := net.Dial("unix", sock); err == nil {
				_ = conn.Close()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	ccWaitExit(t, h)
	close(stop)
	<-dialed

	info, statErr := os.Stat(filepath.Dir(sock))
	if statErr != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir mode = %v, %v", info.Mode().Perm(), statErr)
	}
}
