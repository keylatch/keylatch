package cli

import (
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/guard"
	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/harness/installer"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
)

// installFlags are the options every harness install shares.
type installFlags struct {
	project, dryRun, upgrade, all bool
	configDirs                    []string
	parts                         installer.Parts
	mcpProxies                    []string
}

// sandboxSockets are the daemon sockets a harness sandbox has to allow. Windows
// reaches the daemon through named pipes, which no sandbox setting names.
func sandboxSockets() []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []string{paths.ControlSocket(llmcontext.DefaultLookup), paths.BrokerSocket(llmcontext.DefaultLookup)}
}

// proxies parses the --mcp-proxy values, each <connection>=<url>.
func (f installFlags) proxies() ([]installer.Proxy, error) {
	var out []installer.Proxy
	for _, v := range f.mcpProxies {
		conn, url, ok := strings.Cut(v, "=")
		if !ok {
			return nil, NewUsageError("--mcp-proxy %q: use <connection>=<url>", v)
		}
		out = append(out, installer.Proxy{Connection: conn, URL: url})
	}
	if len(out) > 0 && !f.parts.Resolve().MCP {
		return nil, NewUsageError("--mcp-proxy writes the MCP configuration: add --mcp or name no part")
	}
	return out, nil
}

func (f installFlags) opts() guard.InstallOpts {
	o := guard.InstallOpts{Upgrade: f.upgrade, DryRun: f.dryRun, ConfigDirs: f.configDirs, SocketPaths: sandboxSockets()}
	if f.project {
		o.ProjectDir = "."
	}
	return o
}

func addInstallFlags(cmd *cobra.Command, f *installFlags) {
	cmd.Flags().BoolVar(&f.project, "project", false, "write the current project's files instead of the user's")
	cmd.Flags().BoolVar(&f.upgrade, "upgrade", false, "refresh installed entries in place: new binary path, matcher and timeout")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "print a unified diff of every change and write nothing")
	cmd.Flags().StringSliceVar(&f.configDirs, "config-dir", nil, "also install into this Claude Code configuration directory; repeatable (claude-code only)")
	cmd.Flags().BoolVar(&f.all, "all", false, "every harness found on this machine")
}

func newAgentInstallCmd() *cobra.Command {
	var f installFlags
	cmd := &cobra.Command{
		Use:   "install <harness> [--guard] [--mcp] [--rules]",
		Short: "Install the Keylatch guard, MCP server and rules into an agent harness",
		Long: `Install writes, by structured merge that keeps every other key, hook and
comment, selected components into a harness's own configuration:

  --guard   a pre-tool hook that runs 'keylatch guard hook --harness <id>', which
            denies credential reads, secret-manager calls and environment dumps
  --mcp     the Keylatch MCP server ('keylatch mcp --stdio')
  --rules   a block in the harness's rules file telling the agent to use
            'keylatch run' and never to ask for keys
  --sandbox Claude Code sandbox settings and socket access; turns the sandbox on.
            Linux permits all Unix socket creation, macOS permits named sockets

With none of the three named, all of them are installed. Every file is saved as
<name>.keylatch.bak before it changes; --dry-run prints the diff instead.
Installing the guard into Claude Code also adds read denies for Keylatch's state
(sandbox.filesystem.denyRead and permissions.deny Read rules) without turning the
sandbox on. Without --sandbox they stop only Claude's Read, Glob and Grep tools:
a Bash command such as cat can still read the state. Only Claude Code gets state
read denies; the other harnesses get none. With --project
only home-relative (~/...) entries are written, because a project file can be
committed. Uninstall removes exactly the entries added, which are recorded in
<settings>.keylatch.denies.json; an uninstall that names no part also removes the
socket allowance of an earlier --sandbox install; --upgrade also claims identical entries already
in the file (for example from an earlier --sandbox install), so an uninstall
removes those too.
Sandbox settings require --sandbox and are never part of the default install.
--mcp-proxy <connection>=<url> registers a remote server beside Keylatch's MCP
server without writing its token into the harness configuration.

` + harnessTable() + `
Aider and Goose have no hook mechanism: 'keylatch setup agent aider' prints
how to start them with 'keylatch run --agent' and changes no file.

Example:
  keylatch setup agent claude-code --dry-run
  keylatch setup agent --all`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runHarnessInstall(c, args, f)
		},
	}
	addInstallFlags(cmd, &f)
	cmd.Flags().BoolVar(&f.parts.Guard, "guard", false, "install the pre-tool hook")
	cmd.Flags().BoolVar(&f.parts.MCP, "mcp", false, "register the MCP server")
	cmd.Flags().BoolVar(&f.parts.Rules, "rules", false, "write the rules block")
	cmd.Flags().BoolVar(&f.parts.Sandbox, "sandbox", false, "merge Keylatch's sandbox settings into Claude Code's settings (never part of the default set)")
	cmd.Flags().StringArrayVar(&f.mcpProxies, "mcp-proxy", nil, "also register a remote MCP server behind 'keylatch mcp proxy', as <connection>=<url>; repeatable")
	return cmd
}

func newAgentUninstallCmd() *cobra.Command {
	var f installFlags
	cmd := &cobra.Command{
		Use:   "uninstall <harness> [--guard] [--mcp] [--rules]",
		Short: "Remove what agent install wrote (needs a human at a terminal)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runHarnessUninstall(c, args, f)
		},
	}
	cmd.Flags().BoolVar(&f.project, "project", false, "remove the current project's files instead of the user's")
	cmd.Flags().BoolVar(&f.dryRun, "dry-run", false, "print the diff and write nothing")
	cmd.Flags().BoolVar(&f.all, "all", false, "every harness found on this machine")
	cmd.Flags().BoolVar(&f.parts.Guard, "guard", false, "remove the pre-tool hook")
	cmd.Flags().BoolVar(&f.parts.MCP, "mcp", false, "remove the MCP server")
	cmd.Flags().BoolVar(&f.parts.Rules, "rules", false, "remove the rules block")
	cmd.Flags().BoolVar(&f.parts.Sandbox, "sandbox", false, "remove the socket allowance from Claude Code's sandbox settings (the other hardening stays)")
	return cmd
}

// harnessTable lists the supported harnesses and what each gets.
func harnessTable() string {
	var b strings.Builder
	b.WriteString("Harnesses:\n")
	for _, d := range harness.All() {
		switch d.Support {
		case harness.SupportGuard:
			fmt.Fprintf(&b, "  %-12s %s hook in %s\n", d.ID, strings.Join(d.Hook.Events, ", "), d.HookDisplay())
		case harness.SupportLaunchOnly:
			fmt.Fprintf(&b, "  %-12s launch only: keylatch run --agent %s\n", d.ID, d.ID)
		}
	}
	return b.String()
}

// harnessTargets resolves the harnesses a command acts on: the named one, or with
// --all every installable harness that is present on this machine.
func harnessTargets(args []string, all bool) ([]harness.Descriptor, error) {
	if all {
		if len(args) > 0 {
			return nil, NewUsageError("name a harness or use --all, not both")
		}
		env, err := harness.SystemEnv()
		if err != nil {
			return nil, NewInternalError("cannot determine the home directory: %v", err)
		}
		var out []harness.Descriptor
		for _, d := range harness.Installable() {
			if harnessPresent(d, env) {
				out = append(out, d)
			}
		}
		if len(out) == 0 {
			return nil, NewUsageError("no supported agent harness was found on this machine; name one explicitly")
		}
		return out, nil
	}
	if len(args) == 0 {
		return nil, NewUsageError("name a harness (one of %s) or use --all", strings.Join(installableIDs(), ", "))
	}
	d, ok := harness.Resolve(args[0])
	if !ok {
		return nil, NewUsageError("unknown harness %q\n\nSupported: %s\nExample: keylatch setup agent claude-code", args[0], strings.Join(installableIDs(), ", "))
	}
	return []harness.Descriptor{d}, nil
}

func installableIDs() []string {
	var ids []string
	for _, d := range harness.Installable() {
		ids = append(ids, d.ID)
	}
	return ids
}

// harnessPresent reports whether the harness's configuration directory exists
// or one of its executables is on PATH.
func harnessPresent(d harness.Descriptor, env harness.Env) bool {
	if installer.Inspect(d, env).Detected {
		return true
	}
	return slices.ContainsFunc(d.Executables, func(exe string) bool {
		_, err := exec.LookPath(exe)
		return err == nil
	})
}

func launchOnlyUsage(w io.Writer, d harness.Descriptor) {
	fmt.Fprintf(w, "%s has no hook mechanism, so Keylatch edits none of its files.\n", d.Name)
	fmt.Fprintf(w, "Start it through Keylatch instead:\n\n  keylatch run --agent %s\n\n", d.ID)
	fmt.Fprintln(w, "The session runs as a registered agent: Keylatch serves it placeholders and gateway")
	fmt.Fprintln(w, "credentials, never the stored values.")
}

func runHarnessInstall(cmd *cobra.Command, args []string, f installFlags) error {
	ds, err := harnessTargets(args, f.all)
	if err != nil {
		return err
	}
	if len(f.configDirs) > 0 && (len(ds) != 1 || ds[0].ID != string(guard.AgentClaudeCode)) {
		return NewUsageError("--config-dir applies to claude-code only")
	}
	proxies, err := f.proxies()
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	for _, d := range ds {
		if d.Support == harness.SupportLaunchOnly {
			launchOnlyUsage(w, d)
			continue
		}
		res, err := guard.InstallHarness(d, installer.Options{Parts: f.parts, Proxies: proxies}, f.opts())
		if err != nil {
			return fmt.Errorf("agent install: %s: %w", d.ID, err)
		}
		if len(ds) > 1 {
			fmt.Fprintf(w, "== %s\n", d.Name)
		}
		printInstall(w, res, f.dryRun)
		printDenyNote(w, d, f)
		if d.ID == "cursor" && f.parts.Resolve().Guard && !f.dryRun {
			printCursorIgnore(w)
		}
	}
	if !f.dryRun {
		fmt.Fprintln(w, "\nTo verify: keylatch doctor --agents")
	}
	return nil
}

// printDenyNote says what the state read denies cover for d.
func printDenyNote(w io.Writer, d harness.Descriptor, f installFlags) {
	if f.dryRun {
		return
	}
	parts := f.parts.Resolve()
	if d.ID != string(guard.AgentClaudeCode) {
		if parts.Guard {
			fmt.Fprintf(w, "State read denies: not supported for %s\n", d.ID)
		}
		return
	}
	if !parts.Guard && !parts.Sandbox {
		return
	}
	fmt.Fprintln(w, "State read denies added to Claude Code's settings. Without --sandbox they stop only")
	fmt.Fprintln(w, "Claude's Read, Glob and Grep tools; a Bash command such as cat can still read the state.")
	if f.project {
		fmt.Fprintln(w, "Project scope: only home-relative (~/...) entries were written.")
	}
}

func printCursorIgnore(w io.Writer) {
	fmt.Fprintln(w, "\nCursor does not currently enforce a beforeReadFile deny for agent reads, so the")
	fmt.Fprintln(w, "read hook is defence in depth only. Cursor's ignore files apply per project;")
	fmt.Fprintln(w, "add these patterns to each project's .cursorignore, or to the global ignore")
	fmt.Fprintln(w, "list in Cursor's user settings (the docs name no file path for it):")
	fmt.Fprintln(w)
	for _, pattern := range guard.CursorIgnorePatterns() {
		fmt.Fprintf(w, "  %s\n", pattern)
	}
}

var roleLabels = map[string]string{installer.RoleHook: "Hook", installer.RoleMCP: "MCP server", installer.RoleRules: "Rules", installer.RoleSandbox: "Sandbox settings"}

func roleLabel(roles []string) string {
	var labels []string
	for _, r := range roles {
		labels = append(labels, roleLabels[r])
	}
	return strings.Join(labels, " and ")
}

func printInstall(w io.Writer, res installer.Result, dryRun bool) {
	for _, c := range res.Changes {
		label := roleLabel(c.Roles)
		switch {
		case c.Changed && dryRun:
			fmt.Fprint(w, c.Diff)
		case c.Changed && c.Backup != "":
			fmt.Fprintf(w, "%s written to: %s (previous file saved as %s)\n", label, c.Path, c.Backup)
		case c.Changed:
			fmt.Fprintf(w, "%s written to: %s\n", label, c.Path)
		default:
			fmt.Fprintf(w, "%s already installed in: %s (use --upgrade to refresh it)\n", label, c.Path)
		}
	}
	for _, n := range res.Notes {
		fmt.Fprintf(w, "Note: %s\n", n)
	}
}

// uninstallParts is what an uninstall of d removes. With no part named it removes
// everything an install can have added, which for Claude Code includes the socket
// allowance of --sandbox (an install never adds that unasked, but one the user
// asked for earlier would otherwise outlive the uninstall). Naming a part removes
// that part only.
func uninstallParts(d harness.Descriptor, named installer.Parts) installer.Parts {
	if named.Guard || named.MCP || named.Rules || named.Sandbox || d.ID != string(guard.AgentClaudeCode) {
		return named
	}
	return installer.Parts{Guard: true, MCP: true, Rules: true, Sandbox: true}
}

func runHarnessUninstall(cmd *cobra.Command, args []string, f installFlags) error {
	ds, err := harnessTargets(args, f.all)
	if err != nil {
		return err
	}
	var names []string
	for _, d := range ds {
		names = append(names, d.Name)
	}
	if _, err := requirePresence(cmd.Context(), presence.ActionGuardUninstall, "Remove the Keylatch integration from %s", strings.Join(names, ", ")); err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	for _, d := range ds {
		if d.Support != harness.SupportGuard {
			fmt.Fprintf(w, "%s: nothing to remove; Keylatch edits none of its files.\n", d.Name)
			continue
		}
		res, err := guard.UninstallHarness(d, installer.Options{Parts: uninstallParts(d, f.parts)}, f.opts())
		if err != nil {
			return fmt.Errorf("agent uninstall: %s: %w", d.ID, err)
		}
		if !res.Changed() {
			fmt.Fprintf(w, "No Keylatch integration found for %s.\n", d.Name)
			continue
		}
		for _, c := range res.Changes {
			switch {
			case c.Changed && f.dryRun:
				fmt.Fprint(w, c.Diff)
			case c.Changed:
				fmt.Fprintf(w, "%s removed from %s: %s\n", roleLabel(c.Roles), d.Name, c.Path)
			}
		}
	}
	return nil
}
