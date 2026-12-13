package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/proc"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/version"
)

// newBrokerCmd runs the system broker. keylatchd.service starts it under the
// keylatch account with the device root in $CREDENTIALS_DIRECTORY and the
// socket passed by systemd.
func newBrokerCmd() *cobra.Command {
	var socket, stateRoot, binary string
	var service bool
	cmd := &cobra.Command{
		Use:   "broker",
		Short: "Run the system broker (started by keylatchd.service)",
		Long: `broker holds the key hierarchy, the secret store, the policy and the audit log
under its own OS user and answers keylatch clients on its socket (a named pipe
on Windows). It needs the device root the platform hands it (the systemd
credential on Linux, the System keychain on macOS, the CNG-sealed file on
Windows), so run it through the service manager, not from a shell.
'keylatch setup broker' sets the service up.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !slices.Contains([]string{"linux", "darwin", "windows"}, runtime.GOOS) {
				return fmt.Errorf("keylatchd: the system broker runs on Linux, macOS and Windows only")
			}
			// prepare is everything that can fail for want of a setting. Under the
			// service manager it runs while the service is still starting, after the
			// service's check of its own program, so a failure is a failed start.
			prepare := func() (func(ctx context.Context) error, error) {
				if binary == "" {
					resolved, err := siblingKeylatch()
					if err != nil {
						return nil, err
					}
					binary = resolved
				}
				// The partitions serve placeholder and adapter sessions from the
				// provider templates, so the broker loads the registry first.
				if err := registry.InitFromConfig(cmd.Context(), os.Getenv); err != nil {
					return nil, fmt.Errorf("keylatchd: registry: %w", err)
				}
				opts, err := brokerd.PrepareOptions(brokerd.Options{
					Version:     version.Version,
					StateRoot:   stateRoot,
					Socket:      socket,
					Binary:      binary,
					Env:         os.Getenv,
					PID:         os.Getpid(),
					Harden:      proc.Harden,
					Unsetenv:    os.Unsetenv,
					RequireLock: true,
					Out:         cmd.OutOrStdout(),
				})
				if err != nil {
					return nil, err
				}
				return func(ctx context.Context) error { return brokerd.Run(ctx, opts) }, nil
			}
			if service || brokerd.IsWindowsService() {
				return brokerd.RunServicePrepared(brokerd.WindowsServiceName, func() (func(ctx context.Context, args []string) error, error) {
					// A service has no stderr to read: a crash goes to a file in the
					// state directory. Failing to open it does not stop the broker.
					if err := brokerd.TraceCrashes(stateRoot); err != nil {
						slog.Warn("a crash of the service will leave no report", "error", err)
					}
					run, err := prepare()
					if err != nil {
						return nil, err
					}
					return func(ctx context.Context, _ []string) error { return run(ctx) }, nil
				})
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
			defer stop()
			run, err := prepare()
			if err != nil {
				return err
			}
			return run(ctx)
		},
	}
	cmd.Flags().BoolVar(&service, "service", false, "run under the Windows service control manager")
	cmd.Flags().StringVar(&socket, "socket", brokerd.DefaultSocket, "broker socket path when systemd or launchd does not pass one")
	cmd.Flags().StringVar(&stateRoot, "state", brokerd.DefaultStateRoot, "state directory")
	cmd.Flags().StringVar(&binary, "keylatch-bin", "", "keylatch executable the daemon runs for served verbs (default: next to keylatchd)")
	return cmd
}
