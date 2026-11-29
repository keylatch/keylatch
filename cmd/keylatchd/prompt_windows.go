package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/winprompt"
)

// Two parts of the Windows secure password prompt are this same binary under
// another name, so nothing else of the daemon starts: the on-demand SYSTEM
// service that launches the prompt (selected by its command line under the
// service manager), and the prompt program it starts on the secure desktop
// (selected by the name it runs under).
func init() {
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
	}
}
