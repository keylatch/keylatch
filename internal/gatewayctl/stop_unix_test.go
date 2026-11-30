//go:build !windows

package gatewayctl_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gatewayctl"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// terminator is a Process that records the PIDs it was asked to end and does
// nothing else, so the process it names keeps running.
type terminator struct {
	err    error
	called []int
}

func (*terminator) Launch(context.Context, string) (<-chan error, func(), error) {
	return nil, nil, errors.New("not used")
}

func (t *terminator) Terminate(pid int) error {
	t.called = append(t.called, pid)
	return t.err
}

// idleGateway starts a process the PID file names and returns a service that confirms it.
func idleGateway(t *testing.T, proc gatewayctl.Process, timeout time.Duration) (*gatewayctl.Service, llmcontext.Lookup, *exec.Cmd) {
	t.Helper()
	lookup := isolatedEnv(t, nil)
	idle := exec.Command(os.Args[0])
	idle.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := idle.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = idle.Process.Kill()
		_, _ = idle.Process.Wait()
	})
	if err := os.MkdirAll(filepath.Dir(paths.GatewayPID(lookup)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := gateway.WritePID(paths.GatewayPID(lookup), idle.Process.Pid); err != nil {
		t.Fatal(err)
	}
	svc := gatewayctl.New(gatewayctl.Options{
		Env: lookup, SigningKey: fixedKey(t), Process: proc, StopTimeout: timeout,
		Verify: func(context.Context, int) (bool, bool) { return true, true },
	})
	return svc, lookup, idle
}

func TestStopReportsAFailedSignalAndKeepsThePidFile(t *testing.T) {
	proc := &terminator{err: errors.New("operation not permitted")}
	svc, lookup, idle := idleGateway(t, proc, time.Second)
	if _, err := svc.Stop(context.Background()); err == nil || err.Error() != "operation not permitted" {
		t.Fatalf("Stop error = %v, want the signal failure", err)
	}
	if len(proc.called) != 1 || proc.called[0] != idle.Process.Pid {
		t.Errorf("signalled %v, want only %d", proc.called, idle.Process.Pid)
	}
	if _, running := gateway.IsRunning(paths.GatewayPID(lookup)); !running {
		t.Error("the PID file of a process that was not stopped must stay")
	}
}

func TestStopGivesUpWhenTheCallerCancels(t *testing.T) {
	svc, _, _ := idleGateway(t, &terminator{}, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := svc.Stop(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop error = %v, want the context's error", err)
	}
}
