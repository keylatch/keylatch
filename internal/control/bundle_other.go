//go:build !windows

package control

func storeRoots() ([]byte, error) { return nil, errNoSystemRoots }
