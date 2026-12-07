package exec

import (
	"fmt"
	"os/exec"
)

// Resolve returns the absolute path for bin using exec.LookPath.
// Returns "" if the binary is not found (no panic, no error).
// Used for optional binaries: op, bw, sops, docker.
func Resolve(bin string) string {
	p, err := exec.LookPath(bin)
	if err != nil {
		return ""
	}
	return p
}

// MustResolve returns the absolute path for bin.
// Panics with a clear message if the binary is not found.
// Used for required binaries that must be present at startup.
//
// It is safe only where a panic ends process startup, such as a package-level
// initializer. Inside a gateway handler, daemon request loop or sidecar, use
// Resolve and handle the error instead.
func MustResolve(bin string) string {
	p := Resolve(bin)
	if p == "" {
		panic(fmt.Sprintf("exec: required binary %q not found in PATH", bin))
	}
	return p
}
