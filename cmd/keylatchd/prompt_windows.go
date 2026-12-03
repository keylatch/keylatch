package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/winprompt"
)

// Three parts of the Windows broker are this same binary under another name, so
// nothing else of the daemon starts: the on-demand SYSTEM service that launches
// the secure password prompt and the one that starts contained runs (each
// selected by its command line under the service manager), and the prompt
// program the first starts on the secure desktop (selected by the name it runs
// under). main runs them first. They must not
// run from an init function: the service manager calls the service on a
// thread of its own, and Go holds such calls until package initialization
// has finished, so a service started during it never reports that it runs.
func runPromptParts() {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	switch {
	case name == winprompt.UIArg0 && len(os.Args) == 2:
		if err := winprompt.RunUI(os.Args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "keylatch secure prompt:", err)
			os.Exit(1)
		}
		os.Exit(0)
	case len(os.Args) == 2 && os.Args[1] == brokerd.PromptServiceArg && brokerd.IsWindowsService():
		if err := brokerd.RunService(brokerd.WindowsPromptServiceName, brokerd.ServePromptHelper); err != nil {
			fmt.Fprintln(os.Stderr, "keylatch secure prompt service:", err)
			os.Exit(1)
		}
		os.Exit(0)
	case len(os.Args) == 2 && os.Args[1] == brokerd.SandboxServiceArg && brokerd.IsWindowsService():
		if err := brokerd.RunService(brokerd.WindowsSandboxServiceName, brokerd.ServeSandboxHelper); err != nil {
			fmt.Fprintln(os.Stderr, "keylatch sandbox service:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}
