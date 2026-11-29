package gatewayctl

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/keylatch/keylatch/internal/gateway"
)

// Process launches and ends the gateway process.
type Process interface {
	// Launch starts the gateway with its output appended to logPath. exited
	// receives the result if the process ends; abort kills a start that stalls.
	Launch(ctx context.Context, logPath string) (exited <-chan error, abort func(), err error)
	// Terminate asks the gateway recorded in the PID file to exit.
	Terminate(pidPath string) error
}

// execProcess runs `gateway up` from an executable that serves it: keylatch,
// or keylatchd, whose gateway command is the same one.
type execProcess struct{ exe string }

func (p execProcess) Launch(_ context.Context, logPath string) (<-chan error, func(), error) {
	exe := p.exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, nil, err
		}
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(exe, "gateway", "up") //nolint:gosec // exe is this binary; the arguments are fixed
	cmd.Env = os.Environ()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	detach(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, nil, fmt.Errorf("start the gateway: %w", err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
		_ = logFile.Close()
	}()
	return exited, func() { _ = cmd.Process.Kill() }, nil
}

func (execProcess) Terminate(pidPath string) error { return gateway.SendTerm(pidPath) }
