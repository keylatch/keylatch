//go:build broker

package brokertest

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	cmdTimeout = 3 * time.Minute
	waitDelay  = 10 * time.Second
)

// Result is one finished command.
type Result struct {
	Stdout, Stderr string
	Code           int
}

// Output is stdout and stderr together, for failure messages and matching.
func (r Result) Output() string { return r.Stdout + r.Stderr }

// execCmd runs a command with a timeout. A non-zero exit is a Result, not an
// error; an error means the command could not run at all.
func execCmd(env []string, stdin string, name string, args ...string) (Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.WaitDelay = waitDelay
	ownGroup(cmd)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
	default:
		return res, err
	}
	return res, nil
}

// priv runs a command as root (sudo) or, on Windows, directly: the runner is
// already elevated there.
func priv(name string, args ...string) (Result, error) {
	if runtime.GOOS != "windows" {
		return execCmd(os.Environ(), "", "sudo", append([]string{"-n", name}, args...)...)
	}
	return execCmd(os.Environ(), "", name, args...)
}

func canElevate() bool {
	if runtime.GOOS == "windows" {
		res, err := execCmd(os.Environ(), "", "whoami", "/groups")
		// S-1-16-12288 is the High mandatory level: an elevated token.
		return err == nil && strings.Contains(res.Stdout, "S-1-16-12288")
	}
	res, err := execCmd(os.Environ(), "", "sudo", "-n", "true")
	return err == nil && res.Code == 0
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
