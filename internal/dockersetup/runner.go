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
	"path/filepath"
	"strings"

	"github.com/keylatch/keylatch/internal/onboarding"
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

// Exec is the Runner that runs one docker program, found once.
type Exec struct{ path string }

// NewExec finds the docker program once and keeps its absolute path. It refuses
// a relative path and a program in a directory anyone can write to, since
// whoever can put a file there could receive the vault login.
func NewExec() (*Exec, error) {
	p, err := exec.LookPath("docker")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, onboarding.ErrDockerMissing
		}
		return nil, onboarding.ErrDockerBinary.With(err)
	}
	if !filepath.IsAbs(p) {
		return nil, onboarding.ErrDockerBinary.With(errors.New("relative path " + p))
	}
	// Windows reports every folder as writable by everyone, so the permission
	// bits say nothing there; who may write is in the folder's access list,
	// which this check does not read.
	if fi, err := os.Stat(filepath.Dir(p)); err != nil || (goos != "windows" && fi.Mode().Perm()&0o002 != 0) {
		return nil, onboarding.ErrDockerBinary.With(errors.New("writable directory " + filepath.Dir(p)))
	}
	return &Exec{path: p}, nil
}

// Path is the program that runs.
func (e *Exec) Path() string { return e.path }

// Output implements Runner.
func (e *Exec) Output(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, e.path, args...)
	cmd.Env = filterEnv(os.Environ())
	cmd.Stdin = stdin
	out, errb := &capped{}, &capped{}
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		return nil, &ExitError{Stderr: strings.TrimSpace(errb.String()), Err: err}
	}
	return out.Bytes(), nil
}

// Terminal implements Runner.
func (e *Exec) Terminal(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, e.path, args...)
	cmd.Env = filterEnv(os.Environ())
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

// passedEnv is all docker gets from this process's environment. Anything else,
// such as COMPOSE_* or a KEYLATCH_* value, could change what the recipe says.
var passedEnv = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "TERM": true, "LANG": true, "LC_ALL": true,
	"TMPDIR": true, "XDG_RUNTIME_DIR": true, "XDG_CONFIG_HOME": true,
	"DOCKER_HOST": true, "DOCKER_CONTEXT": true,
	"SYSTEMROOT": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true,
	"PATHEXT": true, "COMSPEC": true, "TEMP": true, "TMP": true,
}

// filterEnv keeps the allowed variables. DOCKER_CONFIG goes along only with a
// DOCKER_CONTEXT, which is stored in it.
func filterEnv(environ []string) []string {
	hasContext := false
	for _, kv := range environ {
		if strings.HasPrefix(kv, "DOCKER_CONTEXT=") {
			hasContext = true
		}
	}
	var out []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		k = strings.ToUpper(k)
		if passedEnv[k] || (hasContext && k == "DOCKER_CONFIG") {
			out = append(out, kv)
		}
	}
	return out
}
