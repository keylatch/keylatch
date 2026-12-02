//go:build windows

package session

import "net"

func listenUnix(string) (net.Listener, error) { return nil, ErrUnsupported }
