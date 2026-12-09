// Package dockersetup runs the gateway in Docker for a person who has typed one
// command: it writes the recipe, keeps the vault login in a volume, starts the
// gateway and proves it with a real request. Every secret reaches Docker on
// standard input or in a volume, never in an argument or on the host's disk.
package dockersetup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Runner runs the docker command.
type Runner interface {
	// Output runs docker with args and stdin and returns what it wrote to
	// standard output. A failure is an *ExitError.
	Output(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error)
	// Terminal runs docker with the person's terminal attached, so a prompt in
	// the container reaches the person.
	Terminal(ctx context.Context, args ...string) error
}

// ExitError is a docker command that failed, with the text docker wrote.
type ExitError struct {
	Stderr string
	Err    error
}

func (e *ExitError) Error() string {
	if e.Stderr != "" {
		return e.Stderr
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// Exec is the Runner that runs the docker program.
type Exec struct{}

// Output implements Runner.
func (Exec) Output(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = stdin
	out, errb := &capped{}, &capped{}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		return nil, &ExitError{Stderr: strings.TrimSpace(errb.String()), Err: err}
	}
	return out.Bytes(), nil
}

// Terminal implements Runner.
func (Exec) Terminal(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return &ExitError{Err: err}
	}
	return nil
}

// maxOutput is the most docker may write to one stream. What a container
// prints is not trusted, and a flood must not fill this computer's memory.
const maxOutput = 16 << 20

var errTooMuch = errors.New("docker wrote more output than Keylatch accepts")

// capped is a buffer that fails the write that would pass maxOutput, which
// stops the command.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxOutput {
		return 0, errTooMuch
	}
	return c.Buffer.Write(p)
}

func notInstalled(err error) bool { return errors.Is(err, exec.ErrNotFound) }
