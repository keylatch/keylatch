//go:build !unix

package control

func lockSocketPath(string) (func(), error) { return func() {}, nil }
