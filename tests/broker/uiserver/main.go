// Command uiserver runs the keylatch UI server with an admin session on a free
// loopback port and prints its one-time sign-in address on the first line of
// standard output. The broker suite starts it as the unprivileged user, because
// the broker answers approval requests only for the account that owns them, and
// it ends when its standard input closes.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/keylatch/keylatch/internal/ui"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "uiserver:", err)
		os.Exit(1)
	}
}

func run() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	bind := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	srv, err := ui.New(ui.ServerOptions{Bind: bind, SigningKey: key, Scope: ui.ScopeAdmin})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	return srv.ServeWithReady(ctx, func(string) error {
		_, err := fmt.Println(srv.BootstrapURL())
		return err
	})
}
