package brokerd

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/keylatch/keylatch/internal/onboardsys"
)

// IsWindowsService reports whether the process was started by the service
// control manager.
func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// RunService runs fn as the Windows service name. fn's context ends when the
// service control manager asks the service to stop. A service has no console,
// so its log goes to the Application event log under the service's name, where
// an administrator reads it.
func RunService(name string, fn func(ctx context.Context, args []string) error) error {
	return RunServicePrepared(name, func() (func(ctx context.Context, args []string) error, error) { return fn, nil })
}

// RunServicePrepared is RunService for a service whose start-up can fail:
// prepare runs while the service manager is told the service is starting, and a
// failure there stops the service with an exit code of its own and an event in the
// Application log, so a failed start shows as one and not as running and then gone.
func RunServicePrepared(name string, prepare func() (func(ctx context.Context, args []string) error, error)) error {
	l, logErr := eventlog.Open(name)
	if logErr == nil {
		defer func() { _ = l.Close() }()
	}
	// The service runs as SYSTEM or as the broker's account: it does not start
	// from a program a user could replace.
	if err := checkServiceImage(name, os.Executable, onboardsys.TrustedExecutable); err != nil {
		if logErr == nil {
			_ = l.Error(1, notStarted(name, err))
		}
		// Tell the service manager the service stopped, with a code of its own,
		// instead of leaving it to time out (error 1053) and be restarted.
		_ = svc.Run(name, stopAtOnce{code: exitUntrustedImage})
		return err
	}
	if logErr == nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(eventWriter{l}, &slog.HandlerOptions{Level: slog.LevelInfo})))
	}
	return svc.Run(name, &serviceHandler{name: name, prepare: prepare, log: l, logErr: logErr})
}

// notStarted is the text of the event a service writes when it refuses to start:
// the check that failed and why.
func notStarted(name string, err error) string {
	return "the " + name + " service did not start: " + err.Error()
}

// exitUntrustedImage is the service-specific exit code of a service that did not
// start because its program is one a user could change.
const exitUntrustedImage = 20

// stopAtOnce is the handler of a service that will not run: it reports the
// service stopped, with the exit code, as soon as the manager asks it to start.
type stopAtOnce struct{ code uint32 }

func (h stopAtOnce) Execute(_ []string, _ <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	return true, h.code
}

type serviceHandler struct {
	name    string
	prepare func() (func(ctx context.Context, args []string) error, error)
	log     *eventlog.Log
	logErr  error
}

// exitStartFailed is the service-specific exit code of a service whose start-up
// failed after its program was found trusted.
const exitStartFailed = 21

// stopGrace bounds how long a stop request waits for the daemon to wind down.
const stopGrace = 20 * time.Second

func (h *serviceHandler) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	run, err := h.prepare()
	if err != nil {
		if h.logErr == nil {
			_ = h.log.Error(1, notStarted(h.name, err))
		}
		return true, exitStartFailed
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, args) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						slog.Error("the service stopped with an error", "error", err)
					}
				case <-time.After(stopGrace):
				}
				return false, 0
			}
		case err := <-done:
			if err != nil {
				slog.Error("the service stopped with an error", "error", err)
				return true, 1
			}
			return false, 0
		}
	}
}

// eventWriter writes each log line it is given as one event, at the level the
// line names.
type eventWriter struct{ l *eventlog.Log }

func (w eventWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	var err error
	switch {
	case strings.Contains(line, " level=ERROR "):
		err = w.l.Error(1, line)
	case strings.Contains(line, " level=WARN "):
		err = w.l.Warning(1, line)
	default:
		err = w.l.Info(1, line)
	}
	return len(p), err
}
