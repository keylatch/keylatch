package doctor

import (
	"context"
	"fmt"

	kexec "github.com/keylatch/keylatch/internal/exec"
	"github.com/keylatch/keylatch/internal/macright"
)

// presenceRightProblem reads the macOS presence right and says what differs
// from the one the installer defines, or "" when it is that one. Reading a right
// needs no privilege.
func presenceRightProblem(ctx context.Context, runner kexec.CommandRunner) string {
	out, _, code, err := runner.Run(ctx, "/usr/bin/security", macright.ReadArgs, nil)
	if err != nil || code != 0 {
		return fmt.Sprintf("the right %s could not be read", macright.Name)
	}
	if err := macright.Check(out); err != nil {
		return err.Error()
	}
	return ""
}

// presenceRightRow warns when the right behind the macOS presence dialog is not
// the one the installer defines: the broker's helper then grants nothing.
func presenceRightRow(b BrokerState) Status {
	st := Status{OK: true, Detail: "the presence right is the one the installer defines"}
	if !b.Installed {
		st.Detail = "the system broker is not installed"
		st.Skipped = true
		return st
	}
	if b.PresenceRight != "" {
		st.Warn = true
		st.Detail = "presence is refused until the right is restored: " + b.PresenceRight
		st.Fix = "Run: sudo keylatch broker install"
	}
	return st
}
