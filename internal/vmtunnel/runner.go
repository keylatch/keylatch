package vmtunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
)

// maxOutput bounds what a remote command may hand back.
const maxOutput = 64 << 10

// Runner runs one command, feeds it stdin and returns what it wrote to
// standard output. A command that ran and failed is a nonzero Exit, not an
// error; an error means it could not run or was stopped.
type Runner interface {
	Run(ctx context.Context, argv []string, stdin io.Reader) (Result, error)
}

// Result is the outcome of a command.
type Result struct {
	Stdout []byte
	// Stderr is what the command wrote to standard error, capped. It is never
	// shown as it is: see SafeStderr.
	Stderr []byte
	Exit   int
}

// ExecRunner runs commands on this computer.
type ExecRunner struct {
	// Env replaces the environment when non-nil.
	Env []string
}

type capWriter struct {
	buf bytes.Buffer
	n   int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.n - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, argv []string, stdin io.Reader) (Result, error) {
	if len(argv) == 0 {
		return Result{}, errors.New("no command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // argv is built from validated parts
	out, errOut := &capWriter{n: maxOutput}, &capWriter{n: maxOutput}
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = stdin, out, errOut, r.Env
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return Result{Stdout: out.buf.Bytes(), Stderr: errOut.buf.Bytes()}, nil
	case errors.As(err, &ee) && ctx.Err() == nil:
		return Result{Stdout: out.buf.Bytes(), Stderr: errOut.buf.Bytes(), Exit: ee.ExitCode()}, nil
	}
	return Result{}, err
}
