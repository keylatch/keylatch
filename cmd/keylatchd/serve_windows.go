package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/winpipe"
)

// listenControl opens the in-user control pipe. On Windows the daemon identifies
// clients by their pipe token, so the control socket must be a named pipe.
func listenControl(path string) (io.Closer, error) {
	if !strings.HasPrefix(path, `\\.\pipe\`) {
		return nil, errors.New(`the control socket must be a named pipe (\\.\pipe\...) on Windows`)
	}
	return control.ListenPipe(path)
}

func serveControl(ctx context.Context, srv *control.Server, ln io.Closer) error {
	return srv.ServePipe(ctx, ln.(*winpipe.Listener))
}

// agentDefaults turns the unset ssh-agent and gpg-agent sockets off: they are
// AF_UNIX listeners, and their defaults would sit next to the control path,
// which on Windows is the shared \\.\pipe namespace.
func agentDefaults(ssh, gpg string) (string, string) {
	if ssh == "" {
		ssh = "off"
	}
	if gpg == "" {
		gpg = "off"
	}
	return ssh, gpg
}
