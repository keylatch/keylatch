package cli

import (
	"fmt"
	"runtime"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// newAuditTreeCmd returns `audit`: the tamper-evident log of every decision.
func newAuditTreeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Read, verify and export the audit log",
		Long: `The audit log records every decision Keylatch makes, without a value, in a
hash-chained append-only file. Pruning old entries is automatic.`,
		Example: `  keylatch audit tail -n 50
  keylatch audit verify
  keylatch audit export --format json --output audit.json`,
	}
	cmd.AddCommand(newAuditTailTreeCmd(), newAuditVerifyCmd(), newAuditExportTreeCmd())
	return cmd
}

func newAuditTailTreeCmd() *cobra.Command {
	tail, since := newAuditTailCmd(), newAuditSinceCmd()
	cmd := &cobra.Command{
		Use:   "tail",
		Short: "Show the latest audit events, or the events since a time",
		Long: `Show the last events of the audit log (-n sets how many) and, with --follow,
keep printing new ones. With --since, show the events of the past duration
(1h, 24h, 7d, 30d) instead, optionally narrowed by --agent, --outcome
(ok, denied, error, warn) and --provider. A filter without --since looks at the
past 24 hours.`,
		Example: `  keylatch audit tail -n 20
  keylatch audit tail --follow
  keylatch audit tail --since 7d --outcome denied`,
		Args: cobra.NoArgs,
	}
	allFlagsFrom(cmd, tail)
	allFlagsFrom(cmd, since)
	cmd.Flags().String("since", "", "show the events of the past duration, for example 24h or 7d")
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		window, _ := c.Flags().GetString("since")
		if window == "" && (c.Flags().Changed("agent") || c.Flags().Changed("outcome") || c.Flags().Changed("provider")) {
			window = "24h"
		}
		if window != "" {
			return delegate(c, since, []string{window})
		}
		return delegate(c, tail, nil)
	}
	return cmd
}

func newAuditExportTreeCmd() *cobra.Command {
	export, prune := newAuditExportCmd(), newAuditRetentionCmd()
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export the audit log, and optionally prune what is past retention",
		Long: export.Long + `

--prune removes the entries older than the retention period (audit.retain_days,
365 days by default) after the export. The daemon also prunes on its own. A pruned
log still verifies: see 'keylatch audit verify'.`,
		Example: `  keylatch audit export --format json --output audit.json
  keylatch audit export --format json --output audit.json --prune`,
		Args: cobra.NoArgs,
	}
	allFlagsFrom(cmd, export)
	cmd.Flags().Bool("prune", false, "remove entries older than the retention period after exporting")
	cmd.RunE = func(c *cobra.Command, _ []string) error {
		p, _ := c.Flags().GetBool("prune")
		if p && brokerStoreActive(llmcontext.DefaultLookup) {
			return NewUsageError("audit export --prune is not available with the system broker: the broker prunes its own audit log, and a user cannot")
		}
		if err := delegate(c, export, nil); err != nil {
			return err
		}
		if p {
			return delegate(c, prune, nil)
		}
		return nil
	}
	return cmd
}

// newBrokerTreeCmd returns `broker`: the system broker that keeps keys, secrets,
// policy and the audit log under its own OS user.
func newBrokerTreeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "broker",
		Short: "Inspect and maintain the system broker",
		Long: `The system broker keeps keys, secrets, policy and the audit log under its own
OS user. Install it with 'keylatch setup broker'. Upgrade it together with the
CLI: a CLI that talks to an older broker sends requests the broker may not know.`,
		Example: `  keylatch broker status
  sudo keylatch broker upgrade
  keylatch broker machine list`,
	}
	cmd.AddCommand(newBrokerStatusCmd(), newBrokerAdoptCmd(), newBrokerUpgradeCmd(), newBrokerUninstallCmd(),
		newBrokerServiceCmd(), newBrokerMachineCmd())
	return cmd
}

func newBrokerServiceCmd() *cobra.Command {
	enroll, render, list, revoke := newServiceEnrollCmd(), newServiceRenderCmd(), newServiceListCmd(), newServiceRevokeCmd()
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Let systemd units receive a connection",
		Long: `Enrol the service units that may receive a connection's credential from the
broker, list them and remove them.`,
		Example: `  keylatch broker service list`,
	}
	add := &cobra.Command{
		Use:   "add <connection> --unit <unit>... [-- <program> [args...]]",
		Short: "Let units receive a connection and print the unit lines that load it",
		Long: enroll.Long + `

After enrolling, the unit lines that load the credential are printed; --format
picks their form.`,
		Example: `  keylatch broker service add github --unit deploy.service
  keylatch broker service add github --unit deploy.service --scope user`,
		Args: enroll.Args,
	}
	allFlagsFrom(add, enroll)
	allFlagsFrom(add, render)
	add.RunE = func(c *cobra.Command, args []string) error {
		if err := delegate(c, enroll, args); err != nil {
			return err
		}
		return delegate(c, render, args[:1])
	}
	rm := revoke
	rm.Use = "remove <connection>"
	rm.Short = "Stop units receiving a connection"
	rm.Example = `  keylatch broker service remove github
  keylatch broker service remove github --unit deploy.service`
	list.Example = `  keylatch broker service list --json`
	cmd.AddCommand(add, list, rm)
	return cmd
}

func newBrokerMachineCmd() *cobra.Command {
	cmd := newMachineCmd()
	cmd.Example = `  keylatch broker machine list`
	for _, sub := range cmd.Commands() {
		switch sub.Name() {
		case "issue":
			sub.Use = "add --domain <namespace> --name <name> --caps <c1,c2> --ttl <duration> --out <file>"
			sub.Short = "Issue a machine credential"
			sub.Example = `  keylatch broker machine add --domain default --name ci --caps call --ttl 24h --out ci.key`
		case "revoke":
			sub.Use = "remove <name>"
			sub.Short = "Revoke a machine credential (needs your presence)"
			sub.Example = `  keylatch broker machine remove ci`
		case "list":
			sub.Example = `  keylatch broker machine list --json`
		}
	}
	return cmd
}

// newGatewayTreeCmd returns `gateway`: the local gateway that serves provider
// requests with credentials the agent never sees.
func newGatewayTreeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Run the local gateway and manage its tokens",
		Long: `The gateway serves provider requests with a credential the caller never sees.
'keylatch gateway up' starts it (creating its signing key and settings the first
time) and 'keylatch gateway apply' changes all of its configuration from a file:
connections, proxy listeners and mint policy. 'keylatch gateway egress serve'
runs a per-job egress session for one job.`,
		Example: `  keylatch gateway up
  keylatch gateway status
  keylatch gateway token create ci-bot --ttl 8h`,
	}
	up, down, status := newGatewayUpCmd(), newGatewayDownCmd(), newGatewayStatusCmd()
	cmd.AddCommand(gatewayUpWithInit(up), gatewayDownWithService(down), gatewayStatusWithService(status),
		newGatewayLogsCmd(), newGatewayApplyCmd(), newGatewayTokenCmd(), newEgressCmd())
	return cmd
}

func serviceInstallCmd() (*cobra.Command, error) {
	switch runtime.GOOS {
	case "linux":
		c := newGatewaySystemdInstallCmd()
		_ = c.Flags().Set("now", "true")
		return c, nil
	case "darwin":
		return newGatewayInstallCmd(), nil
	}
	return nil, NewUsageError("--service installs the gateway as an OS service on Linux (systemd) and macOS (launchd) only")
}

func gatewayUpWithInit(up *cobra.Command) *cobra.Command {
	run := up.RunE
	up.Short = "Start the gateway, creating its signing key and settings on first use"
	up.Long = `Start the local gateway. The first run creates the signing key and the gateway
settings; later runs keep them. With --service, install and start the gateway as
an OS service instead (a systemd user unit on Linux, a LaunchAgent on macOS).

While the audit log cannot record, the gateway refuses every request with 503
audit_unavailable. --no-audit turns that protection off on purpose: the gateway
then serves credentials without recording them and without refusing when the log
is unavailable. It needs a human at the terminal and runs in the foreground only,
and "gateway status" reports "audit: off" while it runs.`
	up.Example = `  keylatch gateway up
  keylatch gateway up --detach
  keylatch gateway up --service`
	up.Flags().Bool("service", false, "install and start the gateway as an OS service instead of running it here")
	up.RunE = func(c *cobra.Command, args []string) error {
		if svc, _ := c.Flags().GetBool("service"); svc {
			inst, err := serviceInstallCmd()
			if err != nil {
				return err
			}
			return delegate(c, inst, nil)
		}
		if err := delegate(c, newGatewayInitCmd(), nil); err != nil {
			return err
		}
		return run(c, args)
	}
	return up
}

func gatewayDownWithService(down *cobra.Command) *cobra.Command {
	run := down.RunE
	down.Short = "Stop the gateway, or remove its OS service"
	down.Long = `Stop the running gateway. With --service, stop and remove the OS service
instead; the gateway settings and credentials are kept.`
	down.Example = `  keylatch gateway down
  keylatch gateway down --service`
	down.Flags().Bool("service", false, "stop and remove the gateway's OS service")
	down.RunE = func(c *cobra.Command, args []string) error {
		if svc, _ := c.Flags().GetBool("service"); svc {
			if runtime.GOOS != "linux" {
				return NewUsageError("--service removes the systemd user unit; on macOS run: launchctl bootout gui/$(id -u) %s", launchdServiceLabel())
			}
			return delegate(c, newGatewaySystemdUninstallCmd(), nil)
		}
		return run(c, args)
	}
	return down
}

func gatewayStatusWithService(status *cobra.Command) *cobra.Command {
	run := status.RunE
	status.Long = `Show whether the gateway is running and its effective settings, without any
value. With --json the output also carries "config", the settings in
the form "gateway apply -f" takes, and, when a proxy listener is configured, the proxy CA
certificate. On Linux, --check-backend also checks that the service unit can reach
the backend. It also says whether the audit log is on; "audit: off" means the
running gateway was started with --no-audit.`
	status.Example = `  keylatch gateway status
  keylatch gateway status --json`
	status.Flags().Bool("check-backend", false, "also check that the installed service unit can reach the backend (Linux)")
	status.RunE = func(c *cobra.Command, args []string) error {
		if err := printGatewayStatus(c, run, args); err != nil {
			return err
		}
		if check, _ := c.Flags().GetBool("check-backend"); check {
			if runtime.GOOS != "linux" {
				return NewUsageError("--check-backend inspects the systemd user unit and works on Linux only")
			}
			fmt.Fprintln(c.OutOrStdout())
			sys := newGatewaySystemdStatusCmd()
			return delegate(c, sys, nil)
		}
		return nil
	}
	return status
}
