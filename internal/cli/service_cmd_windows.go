package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// A Windows service is released its connection by who it is, the per-service
// SID of its virtual account and the executable the service control manager
// starts, so there is no credential file to seal.
func init() { platformEnroll = windowsEnrolled }

func windowsEnrolled(c *cobra.Command, connection string, units []string) error {
	out := c.OutOrStdout()
	fmt.Fprintf(out, "enrolled %s for %s\n", strings.Join(units, ", "), connection)
	fmt.Fprintln(out, "each service must run as its own virtual account, NT SERVICE\\<name>, from an executable that only SYSTEM, Administrators and TrustedInstaller can change.")
	fmt.Fprintf(out, "run the service's work with:\n  keylatch run %s --runtime service -- <command>\n", connection)
	fmt.Fprintln(out, "the broker re-checks the service's account, command line and executable on every release; 'keylatch broker service list' shows any change.")
	return nil
}
