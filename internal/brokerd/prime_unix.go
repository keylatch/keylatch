//go:build !windows

package brokerd

import "github.com/keylatch/keylatch/internal/control"

// primeConn returns c: a Unix socket names its peer through the kernel, with
// nothing to read first.
func primeConn(c control.Conn) (control.Conn, error) { return c, nil }
