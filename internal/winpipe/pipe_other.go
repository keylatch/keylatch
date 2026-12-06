//go:build !windows

package winpipe

import (
	"net"
	"time"
)

// Conn is a stub that never exists off Windows.
type Conn struct{ net.Conn }

// CloseWrite is part of the connection contract.
func (*Conn) CloseWrite() error { return ErrUnsupported }

// CloseWhenRead is part of the connection contract.
func (*Conn) CloseWhenRead() error { return ErrUnsupported }

// ClientProcess is part of the connection contract.
func (*Conn) ClientProcess() (pid, session uint32, err error) { return 0, 0, ErrUnsupported }

// ClientSID is part of the connection contract.
func (*Conn) ClientSID() (string, error) { return "", ErrUnsupported }

// ClientToken is part of the connection contract.
func (*Conn) ClientToken() (string, []string, error) { return "", nil, ErrUnsupported }

// Accepted is part of the connection contract.
func (*Conn) Accepted() uint64 { return 0 }

// ClientTokenSession is part of the connection contract.
func (*Conn) ClientTokenSession() (string, []string, uint32, error) {
	return "", nil, 0, ErrUnsupported
}

// OwnerSID is part of the connection contract.
func (*Conn) OwnerSID() (string, error) { return "", ErrUnsupported }

// ServerProcess is part of the connection contract.
func (*Conn) ServerProcess() (uint32, error) { return 0, ErrUnsupported }

// Listener is a stub that never exists off Windows.
type Listener struct{}

// Listen reports ErrUnsupported.
func Listen(string, string) (*Listener, error) { return nil, ErrUnsupported }

// ListenMax reports ErrUnsupported.
func ListenMax(string, string, uint32) (*Listener, error) { return nil, ErrUnsupported }

// Accept reports ErrUnsupported.
func (*Listener) Accept() (*Conn, error) { return nil, ErrUnsupported }

// Close does nothing.
func (*Listener) Close() error { return nil }

// Dial reports ErrUnsupported.
func Dial(string, time.Duration) (*Conn, error) { return nil, ErrUnsupported }

// Exists reports false: there is no pipe to find.
func Exists(string) bool { return false }
