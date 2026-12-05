package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// confirmPrompt prints prompt and reads a line from stdin. Returns true only
// for "y" or "yes" (case-insensitive). In non-interactive mode (stdin is not a
// TTY), returns false unless --force is used.
func confirmPrompt(c *cobra.Command, prompt string) bool {
	stdin := c.InOrStdin()
	stdinFile, isFile := stdin.(*os.File)
	if isFile && !term.IsTerminal(int(stdinFile.Fd())) {
		// Non-interactive — confirmation not possible.
		return false
	}

	fmt.Fprint(c.ErrOrStderr(), prompt)
	scanner := bufio.NewScanner(stdin)
	if !scanner.Scan() {
		return false
	}
	answer := strings.TrimSpace(strings.ToLower(scanner.Text()))
	return answer == "y" || answer == "yes"
}
