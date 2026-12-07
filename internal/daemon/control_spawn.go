package daemon

import (
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// pollEvery is how often StartServe asks whether the daemon answers.
const pollEvery = 50 * time.Millisecond

// StartServe starts `<binary> serve`, the daemon that answers the control
// socket, as a detached background process with no terminal streams, and
// returns once ready reports that it answers. It stops the process and returns
// an error when it exits first or does not answer within wait.
//
// environ is the whole environment of the daemon; the caller decides what it holds.
//
// The daemon asks for what it needs itself, for example the keychain password,
// so it is started with nothing attached to this process.
func StartServe(binary string, environ []string, ready func() bool, wait time.Duration) error {
	cmd := exec.Command(binary, "serve") //nolint:gosec // G204: the binary is keylatchd next to the running keylatch
	cmd.Env = environ
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	detachCommand(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start keylatchd: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		if ready() {
			return nil
		}
		select {
		case err := <-exited:
			// A concurrent start that lost the socket exits, and the winner answers.
			if ready() {
				return nil
			}
			if err == nil {
				err = errors.New("exited")
			}
			return fmt.Errorf("keylatchd did not start: %w", err)
		case <-deadline.C:
			_ = cmd.Process.Kill()
			return errors.New("keylatchd did not answer in time")
		case <-tick.C:
		}
	}
}
