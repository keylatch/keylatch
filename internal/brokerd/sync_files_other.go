//go:build !unix && !windows

package brokerd

import (
	"errors"
	"os"

	"github.com/keylatch/keylatch/internal/control"
)

func receiveFiles(control.Conn, control.Peer, int) ([]*os.File, error) {
	return nil, errors.New("file descriptor passing is not available on this platform")
}
