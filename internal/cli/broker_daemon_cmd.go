package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/brokerd"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	linuxpkg "github.com/keylatch/keylatch/packaging/linux"
)

// brokerEuid is the effective user id the installer checks; tests replace it so
// a run as root never installs anything.
var brokerEuid = os.Geteuid

// brokerCaller sends requests to the system broker; *control.Client is one.
type brokerCaller interface {
	Call(brokerapi.Request) (brokerapi.Response, error)
}

// The seams tests replace to run the commands without a daemon.
var (
	brokerInstalled = control.BrokerInstalled
	dialBroker      = func(env llmcontext.Lookup) (brokerCaller, error) {
		c, err := control.NewClient(env)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	// dialRawBroker is dialBroker for the session ticket verifier, which must
	// not classify the environment: that would call the verifier again.
	dialRawBroker = func(env llmcontext.Lookup) (brokerCaller, error) {
		c, err := control.NewRawClient(env)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
)

// brokerClient connects to the system broker. It fails when the broker is not
// installed, so a command that needs it never falls back to local key files.
func brokerClient(env llmcontext.Lookup) (brokerCaller, error) {
	if !brokerInstalled(env) {
		return nil, NewUsageError("the system broker is not installed; run 'sudo keylatch setup broker' (Linux with systemd)")
	}
	c, err := dialBroker(env)
	if err != nil {
		return nil, withExitCode(exitcode.OperationFailed, err)
	}
	return c, nil
}

// brokerFailure turns a refused broker reply into the CLI error that names it.
func brokerFailure(op string, resp brokerapi.Response) error {
	msg := fmt.Sprintf("%s: %s", op, resp.Error)
	switch resp.Code {
	case brokerapi.CodePresenceRequired, brokerapi.CodeRefused:
		return NewSecurityBlock("%s", msg)
	case brokerapi.CodeNotFound:
		return withExitCode(exitcode.Missing, errors.New(msg))
	case brokerapi.CodeBadRequest:
		return NewUsageError("%s", msg)
	}
	return withExitCode(exitcode.OperationFailed, errors.New(msg))
}

func withExitCodeOperation(op string, err error) error {
	return withExitCode(exitcode.OperationFailed, fmt.Errorf("%s: %w", op, err))
}

// brokerPrivileged asks the daemon for presence on req and sends it with the
// proof. The daemon builds the sentence the human reads from the request.
func brokerPrivileged(c brokerCaller, op string, req brokerapi.Request) (brokerapi.Response, error) {
	proven, err := brokerd.Prove(c, req)
	if err != nil {
		return brokerapi.Response{}, NewSecurityBlock("%s: %v", op, err)
	}
	resp, err := c.Call(proven)
	if err != nil {
		return resp, withExitCode(exitcode.OperationFailed, fmt.Errorf("%s: %w", op, err))
	}
	if !resp.OK {
		return resp, brokerFailure(op, resp)
	}
	return resp, nil
}

func newBrokerInstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "Install the system broker (needs root or an administrator)",
		Long: `Install the system broker.

Linux (systemd): the keylatch system user, the keylatchd service and socket
units, the polkit policy and a device root sealed with systemd-creds (TPM2 and
the host key when a TPM exists, the host key otherwise). Presence is asked of
you through polkit: your own password, every time.

macOS: the _keylatch account, the LaunchDaemon, the device root (a file only the
_keylatch account can read), the dev.keylatch.presence right and the root helper
that evaluates it. Privileged requests then show the system's own dialog and
need your account password or Touch ID, every time.

Windows: the keylatch broker service (NT SERVICE\keylatch), the state directory with a
service-only ACL, a device root sealed by a CNG key, the named pipe, and the
on-demand keylatch-prompt service that shows the password prompt and the
on-demand keylatch-sandbox service that starts contained runs as you. Run it
from an elevated prompt. Privileged requests then ask for your account password
on the secure desktop, or a Windows Hello gesture once an administrator has run
'keylatch setup broker'.

On macOS and Windows, when the running keylatch is not already in the system
location (a Homebrew or Scoop install, which your account owns), it first copies
keylatch and the keylatchd beside it there, owned by root or the Administrators
and closed to other writers: /usr/local/libexec/keylatch (and /usr/local/bin) on
macOS, Keylatch under Program Files on Windows. The service runs those copies.
Linux runs the programs the package put in /usr/bin and copies nothing.

Run it once. It never replaces an existing device root. After installing, run
'keylatch broker adopt' to move your secrets into the broker.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			var (
				res      brokerd.InstallResult
				err      error
				endpoint = paths.BrokerSocket(llmcontext.DefaultLookup)
			)
			switch runtime.GOOS {
			case "linux":
				in := &brokerd.Installer{Root: "/", Files: linuxpkg.Files, Run: brokerd.ExecRunner{}, Euid: brokerEuid, Out: c.OutOrStdout()}
				res, err = in.Install(c.Context())
			case "darwin":
				res, err = installMac(c.Context(), c.OutOrStdout())
			case "windows":
				res, err = installWindows(c.Context(), c.OutOrStdout())
			default:
				return NewUsageError("broker install: the system broker runs on Linux, macOS and Windows only")
			}
			if err != nil {
				if errors.Is(err, brokerd.ErrNotRoot) || errors.Is(err, brokerd.ErrNotAdmin) {
					return NewSecurityBlock("%v", err)
				}
				return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker install: %w", err))
			}
			for _, f := range res.Written {
				fmt.Fprintf(c.OutOrStdout(), "installed %s\n", f)
			}
			for _, f := range res.Kept {
				fmt.Fprintf(c.OutOrStdout(), "kept      %s\n", f)
			}
			fmt.Fprintf(c.OutOrStdout(), "broker endpoint started: %s\n", endpoint)
			fmt.Fprintln(c.OutOrStdout(), "next: keylatch broker adopt")
			return nil
		},
	}
}

func newBrokerAdoptCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "adopt",
		Short: "Move your in-user secrets and policy into the broker",
		Long: `Move the secrets, the policy and the audit position of your in-user install into
the broker. Every secret is checked with a keyed hash after the move; only then
are your gateway tokens revoked and your in-user key material (the vault
identity, keyring, signing key and audit salt) shredded.

The move needs your presence (polkit, your own password). Every upstream key
that sat in your account is listed afterwards with 'rotate recommended': a
process of your account could have read it.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			bc, err := brokerClient(env)
			if err != nil {
				return err
			}
			src := &adoptRecorder{userSource: newUserSource(c, env)}
			res, err := brokerd.Adopt(c.Context(), src, bc, nil)
			if err != nil {
				if errors.Is(err, brokerd.ErrVerify) {
					return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker adopt: %w; your in-user install was left untouched", err))
				}
				return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker adopt: %w", err))
			}
			if err := brokerapi.WriteAdopted(paths.BrokerAdopted(env), brokerapi.Adopted{At: time.Now().UTC(), UpstreamKey: res.RotateUpstream}); err != nil {
				fmt.Fprintf(c.ErrOrStderr(), "broker adopt: the adoption marker was not written: %v\n", err)
			}
			if asJSON, _ := c.Root().PersistentFlags().GetBool("json"); asJSON {
				return json.NewEncoder(c.OutOrStdout()).Encode(res)
			}
			fmt.Fprintf(c.OutOrStdout(), "adopted %d secret(s), %d verified; %d policy file(s); %d gateway token(s) revoked\n", res.Secrets, res.Verified, res.PolicyFiles, res.TokensRevoked)
			for _, f := range res.Shredded {
				fmt.Fprintf(c.OutOrStdout(), "shredded %s\n", f)
			}
			for _, p := range res.RotateUpstream {
				fmt.Fprintf(c.OutOrStdout(), "rotate recommended: %s\n", p)
			}
			if cmds := src.hostAllowCommands(); len(cmds) > 0 {
				fmt.Fprintln(c.OutOrStdout(), "the default policy denies a process outside any agent scope (a host caller); run these only for connections you use from your own shell:")
				for _, cmd := range cmds {
					fmt.Fprintf(c.OutOrStdout(), "  %s\n", cmd)
				}
			}
			return nil
		},
	}
}

func newBrokerExportToUserCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "export-to-user",
		Short: "Copy the broker's secrets back into an in-user install (downgrade)",
		Long: `Create an in-user install if there is none and copy every secret the broker
holds for you back into it. The broker keeps its copy. Needs your presence.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			bc, err := brokerClient(env)
			if err != nil {
				return err
			}
			sink, cleanup, err := newUserSink(c, env)
			if err != nil {
				return err
			}
			defer cleanup()
			n, err := brokerd.ExportToUser(c.Context(), bc, sink)
			if err != nil {
				return withExitCode(exitcode.OperationFailed, fmt.Errorf("broker uninstall --export: %w", err))
			}
			_ = os.Remove(paths.BrokerAdopted(env))
			fmt.Fprintf(c.OutOrStdout(), "restored %d secret(s) into your in-user install\n", n)
			return nil
		},
	}
}

func newBrokerRotateKeysCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rotate-keys",
		Short: "Rotate the broker master key",
		Long: `Replace the broker master key. Every wrapped key and every stored data key is
rewrapped; no stored value is re-encrypted. Needs your presence.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			bc, err := brokerClient(llmcontext.DefaultLookup)
			if err != nil {
				return err
			}
			resp, err := brokerPrivileged(bc, "broker rotate-keys", brokerapi.Request{Op: brokerapi.OpRotateKeys})
			if err != nil {
				return err
			}
			fmt.Fprintf(c.OutOrStdout(), "master key rotated; now %s\n", resp.Status.KeyID)
			return nil
		},
	}
}

// brokerDaemonStatus is the daemon section of `broker status`.
type brokerDaemonStatus struct {
	Mode      string   `json:"mode"`
	Socket    string   `json:"socket,omitempty"`
	Reachable bool     `json:"reachable"`
	Error     string   `json:"error,omitempty"`
	Version   string   `json:"version,omitempty"`
	KeyID     string   `json:"key_id,omitempty"`
	Policy    string   `json:"policy,omitempty"`
	Presence  string   `json:"presence,omitempty"`
	Secrets   int      `json:"secrets,omitempty"`
	Leftovers []string `json:"in_user_leftovers,omitempty"`
	// Skew is set when the broker refused the request as another version.
	Skew bool `json:"skew,omitempty"`
}

// brokerDaemonState reports whether the system broker serves this user.
func brokerDaemonState(env llmcontext.Lookup) brokerDaemonStatus {
	st := brokerDaemonStatus{Mode: "in-user"}
	if !brokerInstalled(env) {
		return st
	}
	st.Mode, st.Socket = "broker", paths.BrokerSocket(env)
	c, err := dialBroker(env)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	resp, err := c.Call(brokerapi.Request{Op: brokerapi.OpStatus})
	var skew *brokerapi.SkewError
	if errors.As(err, &skew) {
		st.Error, st.Skew = skew.Error(), true
		return st
	}
	if err != nil || !resp.OK || resp.Status == nil {
		st.Error = "the daemon did not answer a status request"
		return st
	}
	s := resp.Status
	st.Reachable, st.Version, st.KeyID, st.Policy, st.Presence, st.Secrets = true, s.Version, s.KeyID, s.Policy, s.Presence, s.Secrets
	st.Leftovers = inUserLeftovers(env)
	return st
}

func renderBrokerDaemon(w io.Writer, st brokerDaemonStatus) {
	fmt.Fprintf(w, "mode: %s\n", st.Mode)
	if st.Mode == "in-user" {
		fmt.Fprintln(w, "in-user mode: defense in depth, not a boundary; 'sudo keylatch setup broker' installs the system broker")
		return
	}
	if !st.Reachable {
		fmt.Fprintf(w, "daemon: not reachable (%s)\n", st.Error)
		return
	}
	fmt.Fprintf(w, "daemon: %s, master key %s, policy %s, presence %s, %d secret(s)\n", st.Version, st.KeyID, st.Policy, st.Presence, st.Secrets)
	if len(st.Leftovers) > 0 {
		fmt.Fprintf(w, "in-user leftovers: %s\n", strings.Join(st.Leftovers, ", "))
	}
}

// inUserLeftovers names the in-user key files that still exist.
func inUserLeftovers(env llmcontext.Lookup) []string {
	var out []string
	for name, p := range map[string]string{
		"identity":     paths.KeyringIdentityPath(env),
		"keyring.json": paths.KeyringPath(env),
		"signing.key":  paths.GatewaySigningKey(env),
		"audit-salt":   paths.AuditSalt(env),
	} {
		if _, err := os.Stat(p); err == nil {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
