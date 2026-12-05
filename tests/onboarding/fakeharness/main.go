// Command fakeharness stands in for an agent harness binary in the onboarding
// end-to-end test. It is installed under the harness's own name (claude), so
// setup finds it, wraps it and records it as the real executable.
//
//	claude agent          print what `keylatch doctor --json` says about the
//	                      session this process runs in
//	claude env NAME       print the value of NAME in this process, or nothing
//
// KEYLATCH_BIN names the keylatch binary the agent mode asks.
package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: claude agent | claude env NAME")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "agent":
		bin := os.Getenv("KEYLATCH_BIN")
		if bin == "" {
			fmt.Fprintln(os.Stderr, "KEYLATCH_BIN is not set")
			os.Exit(2)
		}
		cmd := exec.Command(bin, "doctor", "--json") //nolint:gosec // the test names the binary
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		// doctor exits non-zero when any check fails; the test reads the session
		// block, not the exit code.
		_ = cmd.Run()
	case "env":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: claude env NAME")
			os.Exit(2)
		}
		fmt.Print(os.Getenv(os.Args[2]))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", os.Args[1])
		os.Exit(2)
	}
}
