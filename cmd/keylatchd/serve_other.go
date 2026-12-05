//go:build !windows

package main

import (
	"context"
	"io"
	"net"
	"path/filepath"

	"github.com/keylatch/keylatch/internal/control"
)

func listenControl(path string) (io.Closer, error) { return control.Listen(path) }

func serveControl(ctx context.Context, srv *control.Server, ln io.Closer) error {
	return srv.Serve(ctx, ln.(*net.UnixListener))
}

// containedStateDir puts each contained run's private directories next to the
// control socket.
func containedStateDir(socket string) string { return filepath.Join(filepath.Dir(socket), "runs") }
