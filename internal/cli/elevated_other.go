//go:build !windows

package cli

func elevated() bool { return brokerEuid() == 0 }
