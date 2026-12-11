//go:build !experimental

package cli_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/cli"
	"github.com/keylatch/keylatch/internal/testutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The command surface is fixed: ten commands and help, six hidden plumbing
// commands, 66 visible commands in all. The numbers are pinned on purpose: a
// new command has to be argued for, not slipped in.
const visibleCommandTotal = 66

var topLevelCommands = []string{"audit", "broker", "config", "connection", "doctor", "gateway", "help", "policy", "run", "setup", "ui"}

var hiddenTopLevel = []string{"docker-credential", "git-credential", "guard", "health", "mcp", "sbx-credential"}

var hiddenChildren = []string{"guard hook", "guard scan", "mcp proxy"}

// visiblePaths is every visible command path at every level, exactly. A path
// added, renamed or removed fails TestSurface_FullTree until this list says so.
var visiblePaths = []string{
	"audit", "audit export", "audit tail", "audit verify", "broker", "broker adopt", "broker machine",
	"broker machine add", "broker machine list", "broker machine remove", "broker service",
	"broker service add", "broker service list", "broker service remove", "broker status",
	"broker uninstall", "broker upgrade", "config", "config backup", "config get", "config keys",
	"config keys rotate", "config restore", "config set", "connection", "connection add",
	"connection list", "connection remove", "connection rollback", "connection show",
	"connection test", "doctor", "doctor vm", "gateway", "gateway apply", "gateway down", "gateway egress",
	"gateway egress inspect", "gateway egress serve", "gateway logs",
	"gateway status", "gateway token", "gateway token create", "gateway token list",
	"gateway token revoke", "gateway up", "help", "policy", "policy allow", "policy approvals",
	"policy check", "policy deny", "policy explain", "policy list", "run", "setup", "setup agent",
	"setup broker", "setup ci", "setup devcontainer", "setup docker", "setup github", "setup sbx", "setup vault", "setup vm", "ui",
}

// hiddenPaths is every hidden command path at every level, exactly.
var hiddenPaths = []string{
	"docker-credential", "git-credential", "guard", "guard hook", "guard scan", "health", "mcp",
	"mcp proxy", "sbx-credential",
}

// oldCommands are the command paths the consolidation removed or renamed. None
// may resolve; there are no aliases.
var oldCommands = []string{
	"actors", "actors create", "actors delete", "actors rename", "actors get-default", "actors list",
	"agent", "agent install", "agent setup", "agent snippet", "agent uninstall",
	"egress", "egress serve", "egress inspect",
	"init", "init integration", "init ci", "allow", "grant", "grant create", "grant list", "grant revoke",
	"approve", "approve list", "approve init", "deny",
	"audit since", "audit head", "audit prune",
	"backend", "backend list", "backend login", "backend upgrade-trust",
	"bw", "bw status", "bw lock", "bw unlock", "op", "op signin", "bw-init", "op-init", "keychain-init",
	"migrate", "migrate import", "migrate inventory", "migrate verify", "migrate cipher",
	"bw-list", "op-list", "keychain-list", "keychain-clear", "keychain-repair-acl",
	"keys", "keys status", "keys rewrap", "keyring", "keyring init", "keyring status", "crypto", "crypto calibrate",
	"backup", "restore", "drill", "drill restore", "bootstrap", "ci", "ci exchange",
	"broker install", "broker enroll-presence", "broker export-to-user", "broker rotate-keys", "broker revoke", "broker dry-run",
	"service", "service enroll", "service list", "service revoke", "service render-unit-lines",
	"machine", "machine issue", "machine list", "machine revoke",
	"call", "mint", "catalog", "catalog validate", "registry", "registry list", "registry describe", "registry validate",
	"registry scaffold", "registry reload", "search", "describe", "check-expiry", "completion",
	"config list", "connect", "connect custom", "connections", "list", "secret", "secret add", "secret list", "secret show",
	"secret rm", "secret approve", "secret reject", "disconnect", "rollback", "set", "versions", "destroy-version",
	"local-only", "local-only set", "sync", "sync apply", "test", "validate", "explain", "explain policy", "explain run",
	"explain schema", "gateway init", "gateway install", "gateway systemd", "gateway systemd install", "gateway config",
	"gateway config set", "gateway token renew", "proxy", "proxy up", "proxy ca", "get", "help-topic", "help-topic modes",
	"modes", "security", "recipes", "scope", "install-guard", "token", "token broker", "key", "launch",
	"policy init", "policy import", "policy export", "policy remove", "verify", "version", "status", "env", "paths",
	"runtime", "runtime doctor", "scan", "experimental",
}

// resolves reports whether every word of path names a command, hidden or not.
func resolves(root *cobra.Command, path string) bool {
	cur := root
	for _, word := range strings.Fields(path) {
		var next *cobra.Command
		for _, c := range cur.Commands() {
			if c.Name() == word || slices.Contains(c.Aliases, word) {
				next = c
				break
			}
		}
		if next == nil {
			return false
		}
		cur = next
	}
	return true
}

// fullTree is the command tree as it is at run time: with the help command
// cobra adds when it executes, and with the completion command it would add
// unless the root turns it off.
func fullTree() *cobra.Command {
	root := cli.NewRootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	return root
}

func walk(c *cobra.Command, fn func(path string, c *cobra.Command)) {
	for _, sub := range c.Commands() {
		path := strings.TrimPrefix(sub.CommandPath(), c.Root().Name()+" ")
		fn(path, sub)
		walk(sub, fn)
	}
}

func TestSurface_TopLevelCommands(t *testing.T) {
	var visible, hidden []string
	for _, c := range fullTree().Commands() {
		if c.Hidden {
			hidden = append(hidden, c.Name())
		} else {
			visible = append(visible, c.Name())
		}
	}
	sort.Strings(visible)
	sort.Strings(hidden)
	assert.Equal(t, topLevelCommands, visible, "ten commands plus help, and no others")
	assert.Equal(t, hiddenTopLevel, hidden, "the hidden plumbing is exactly this set")
}

func TestSurface_HiddenChildren(t *testing.T) {
	var got []string
	walk(fullTree(), func(path string, c *cobra.Command) {
		if (c.Hidden || hiddenAncestor(c)) && strings.Contains(path, " ") {
			got = append(got, path)
		}
	})
	sort.Strings(got)
	assert.Equal(t, hiddenChildren, got)
}

func TestSurface_VisibleTotalIsPinned(t *testing.T) {
	n := 0
	walk(fullTree(), func(path string, c *cobra.Command) {
		if !c.Hidden && !hiddenAncestor(c) {
			n++
		}
	})
	assert.Equal(t, visibleCommandTotal, n, "visible commands, including help")
}

func TestSurface_FullTree(t *testing.T) {
	var visible, hidden []string
	walk(fullTree(), func(path string, c *cobra.Command) {
		if c.Hidden || hiddenAncestor(c) {
			hidden = append(hidden, path)
		} else {
			visible = append(visible, path)
		}
	})
	sort.Strings(visible)
	sort.Strings(hidden)
	assert.Equal(t, visiblePaths, visible, "the visible tree, at every level")
	assert.Equal(t, hiddenPaths, hidden, "the hidden tree, at every level")
	assert.Len(t, visible, visibleCommandTotal)
}

func hiddenAncestor(c *cobra.Command) bool {
	for p := c.Parent(); p != nil; p = p.Parent() {
		if p.Hidden {
			return true
		}
	}
	return false
}

func TestSurface_EveryVisibleCommandIsDocumented(t *testing.T) {
	walk(fullTree(), func(path string, c *cobra.Command) {
		if c.Hidden || hiddenAncestor(c) {
			return
		}
		assert.NotEmpty(t, strings.TrimSpace(c.Short), "%s: Short", path)
		assert.NotEmpty(t, strings.TrimSpace(c.Long), "%s: Long", path)
		assert.NotEmpty(t, strings.TrimSpace(c.Example), "%s: Example", path)
	})
}

func TestSurface_OldNamesDoNotResolve(t *testing.T) {
	root := fullTree()
	for _, old := range oldCommands {
		assert.False(t, resolves(root, old), "%q still resolves", old)
	}
	// Names the new tree reuses are checked the other way: they must resolve.
	for _, kept := range []string{"policy list", "policy allow", "audit verify", "gateway token create", "config get", "connection add", "guard hook", "mcp proxy"} {
		assert.True(t, resolves(root, kept), "%q must resolve", kept)
	}
}

// The real binary adds commands only when it executes (completion, __complete);
// walking the tree without executing it would miss them.
func TestSurface_BuiltBinaryHelp(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	testutil.SetupHermeticConfig(t)
	bin := filepath.Join(t.TempDir(), "keylatch")
	build := exec.Command("go", "build", "-o", bin, "github.com/keylatch/keylatch/cmd/keylatch")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	built, err := build.CombinedOutput()
	require.NoError(t, err, string(built))

	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(context.Background(), bin, args...)
		cmd.Env = append(os.Environ(), "KEYLATCH_NO_DAEMON=1")
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		err := cmd.Run()
		return buf.String(), err
	}

	help, err := run("--help")
	require.NoError(t, err, help)
	listed := listedCommands(help)
	assert.Equal(t, topLevelCommands, listed, "keylatch --help lists the ten commands and help only")
	assert.NotContains(t, listed, "completion", "the binary adds no completion command")

	for _, gone := range []string{"completion", "version", "connect", "launch", "call", "status"} {
		out, err := run(gone)
		assert.Error(t, err, "%q must be an unknown command", gone)
		assert.Contains(t, out, "unknown command", gone)
	}
	version, err := run("--version")
	require.NoError(t, err, version)
	assert.Contains(t, version, "keylatch")

	topic, err := run("help", "modes")
	require.NoError(t, err, topic)
	assert.Contains(t, topic, "gateway")
}

// listedCommands reads the command names from the group sections of cobra's
// help output.
func listedCommands(help string) []string {
	groups := []string{"Getting Started", "Daily Use", "Operate", "Additional Commands", "Available Commands"}
	var names []string
	inCommands := false
	for _, line := range strings.Split(help, "\n") {
		switch {
		case slices.Contains(groups, strings.TrimSuffix(line, ":")):
			inCommands = true
		case line != "" && !strings.HasPrefix(line, " "):
			inCommands = false
		case inCommands && len(strings.Fields(line)) > 0:
			names = append(names, strings.Fields(line)[0])
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// setupFlags are the guided setup's own flags. They are pinned for the same
// reason as the commands: a new flag on the first command a person runs has to
// be argued for.
var setupFlags = []string{
	"advanced", "agents", "broker", "config", "connect", "force", "from-env", "namespace",
	"no-daemon-start", "non-interactive", "organization-id", "server", "stdin-field", "vault", "yes",
}

func TestSurface_SetupFlags(t *testing.T) {
	setup, _, err := fullTree().Find([]string{"setup"})
	require.NoError(t, err)
	var got []string
	setup.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			got = append(got, f.Name)
		}
	})
	sort.Strings(got)
	assert.Equal(t, setupFlags, got)
}
