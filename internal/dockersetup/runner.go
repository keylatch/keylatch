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
	cmd.Env = filterEnv(os.Environ())
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, &ExitError{Stderr: strings.TrimSpace(errb.String()), Err: err}
	}
	return out.Bytes(), nil
}

// Terminal implements Runner.
func (Exec) Terminal(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = filterEnv(os.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return &ExitError{Err: err}
	}
	return nil
}

func notInstalled(err error) bool { return errors.Is(err, exec.ErrNotFound) }

// passedEnv is all docker gets from this process's environment. Anything else,
// such as COMPOSE_* or a KEYLATCH_* value, could change what the recipe says.
var passedEnv = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "TERM": true, "LANG": true, "LC_ALL": true,
	"TMPDIR": true, "XDG_RUNTIME_DIR": true, "XDG_CONFIG_HOME": true,
	"DOCKER_HOST": true, "DOCKER_CONTEXT": true, "DOCKER_CONFIG": true, "DOCKER_CERT_PATH": true, "DOCKER_TLS_VERIFY": true,
	"SYSTEMROOT": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true,
	"PATHEXT": true, "COMSPEC": true, "TEMP": true, "TMP": true,
}

func filterEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if passedEnv[strings.ToUpper(k)] {
			out = append(out, kv)
		}
	}
	return out
}
