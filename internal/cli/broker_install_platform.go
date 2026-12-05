package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"runtime"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/paths"
	macospkg "github.com/keylatch/keylatch/packaging/macos"
)

// windowsHost is the machine the Windows installer acts on; tests replace it.
var windowsHost = brokerd.NewWindowsHost

// ownByBroker hands a path to the broker's service account.
func ownByBroker(path string) error {
	u, err := user.Lookup(paths.BrokerUser)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	return chownNoFollow(path, uid, gid)
}

// chownNoFollow gives path to uid and gid unless it is a symbolic link, and never
// follows one: the account the path belongs to could swap a link in.
func chownNoFollow(path string, uid, gid int) error {
	if info, err := os.Lstat(path); err != nil {
		return err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", path)
	}
	return os.Lchown(path, uid, gid)
}

func installMac(ctx context.Context, out io.Writer) (brokerd.InstallResult, error) {
	in := &brokerd.MacInstaller{Root: "/", Files: macospkg.Files, Run: brokerd.ExecRunner{}, Euid: brokerEuid, Out: out, Own: ownByBroker, Self: os.Executable}
	return in.Install(ctx)
}

func installWindows(ctx context.Context, out io.Writer) (brokerd.InstallResult, error) {
	in := &brokerd.WindowsInstaller{Host: windowsHost(), Run: brokerd.ExecRunner{}, Out: out}
	return in.Install(ctx)
}

func enrollWindows(_ context.Context, account, keyFile string) (string, error) {
	if keyFile == "" {
		return "", NewUsageError("pass the PEM public key of the user's Windows Hello key with --key-file")
	}
	pemBytes, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	return brokerd.EnrollWindows(windowsHost(), brokerd.AdminDir(brokerd.DefaultStateRoot), account, pemBytes)
}

func newBrokerEnrollPresenceCmd() *cobra.Command {
	var account, keyFile string
	cmd := &cobra.Command{
		Use:   "enroll-presence",
		Short: "Register a user's Windows Hello key with the broker (needs an administrator)",
		Long: `Register the public key of a user's Windows Hello key. Privileged broker
requests from that account then complete with a Windows Hello gesture instead of
the account password, which every account can use without enrolling.

Only an administrator can enroll, so a program running as the user cannot
register a key of its own and approve itself.

Windows: an elevated prompt runs
'keylatch setup broker --user <DOMAIN\name> --key-file key.pem'.
macOS asks for the account password or Touch ID each time and has nothing to
enroll.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if account == "" {
				return NewUsageError("broker enroll-presence: --user is required")
			}
			var (
				where string
				err   error
			)
			switch runtime.GOOS {
			case "darwin":
				where, err = enrollMac(c.Context(), account, keyFile)
			case "windows":
				where, err = enrollWindows(c.Context(), account, keyFile)
			default:
				return NewUsageError("broker enroll-presence: Linux uses polkit; there is nothing to enroll")
			}
			if err != nil {
				if errors.Is(err, brokerd.ErrNotRoot) || errors.Is(err, brokerd.ErrNotAdmin) {
					return NewSecurityBlock("%v", err)
				}
				return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker enroll-presence: %w", err))
			}
			fmt.Fprintf(c.OutOrStdout(), "enrolled the presence key of %s: %s\n", account, where)
			return nil
		},
	}
	cmd.Flags().StringVar(&account, "user", "", "account whose presence key to enroll")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "PEM public key of the user's Windows Hello key")
	return cmd
}

func enrollMac(context.Context, string, string) (string, error) {
	return "", NewUsageError("broker enroll-presence: macOS asks for the account password or Touch ID each time; there is nothing to enroll")
}
