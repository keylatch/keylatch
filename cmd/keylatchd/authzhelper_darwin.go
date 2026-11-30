package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/presence"
)

// The root helper that evaluates the macOS presence right is this same binary,
// started by its launchd job under another name. Checking the name before
// anything else keeps the helper from running any of the daemon's start-up.
func init() {
	// The prompt program the helper starts, as root, inside the user's session:
	// it shows the system's dialog on an authorization of its own.
	if len(os.Args) == 2 && os.Args[1] == brokerd.MacAuthzPromptArg && os.Geteuid() == 0 {
		if err := brokerd.RunAuthzPrompt(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "keylatch authorization prompt:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if filepath.Base(os.Args[0]) != brokerd.MacAuthzArg0 {
		return
	}
	mode := "release presence"
	if brokerd.PresenceBuildNote() != "" {
		mode = "TEST PRESENCE BUILD: a grant that names no one is accepted"
	}
	fmt.Fprintln(os.Stderr, "keylatch authorization helper starting:", mode)
	if err := runAuthzHelper(); err != nil {
		fmt.Fprintln(os.Stderr, "keylatch authorization helper:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runAuthzHelper() error {
	broker, err := presence.UIDOf(brokerd.MacAccount)
	if err != nil {
		return err
	}
	ln, err := presence.LaunchdListener(brokerd.MacAuthzSocketName)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h := brokerd.NewAuthzHelper(broker)
	if h.RightProblem != nil {
		fmt.Fprintln(os.Stderr, "keylatch authorization helper: granting nothing:", h.RightProblem)
	}
	return h.Serve(ctx, ln)
}
