package control

import (
	"slices"
	"strconv"
	"strings"
)

// Route says how a command line is handled between the thin client and the daemon.
type Route int

const (
	// RouteLocal is not the daemon's: the caller acts on its own state.
	RouteLocal Route = iota
	// RouteExec is read-only: the daemon runs the command and streams its output.
	RouteExec
	// RouteValue returns secret values. The daemon refuses constrained callers;
	// for a human it tells the client to run the command locally.
	RouteValue
	// RouteSession is a run that starts a child: the client asks the daemon for
	// a session and starts the child itself.
	RouteSession
)

// groupVerbs are the top-level commands whose second word names the command.
var groupVerbs = []string{"connection", "policy", "config"}

// execPaths are the read-only command paths the daemon executes for any caller.
var execPaths = []string{"doctor", "connection list", "connection show", "policy explain", "policy check"}

// valuePaths return secret values. The daemon never serves them to agent or
// host callers; for a human it tells the client to run them locally.
var valuePaths = []string{"config backup"}

// persistentBoolFlags and persistentValueFlags are the flags every command
// accepts; they may sit between a group verb and its subcommand.
var (
	persistentBoolFlags  = []string{"--json", "--quiet"}
	persistentValueFlags = []string{"--log-level"}
)

// runBoolFlags and runValueFlags are the flags of "run" that take no value and
// a value. A value flag consumes the next argument whatever it looks like.
var (
	runBoolFlags  = []string{"--clean-env", "--dry-run", "--include-headers", "--json", "--no-daemon-start", "--quiet", "--help"}
	runValueFlags = []string{
		"--account", "--action", "--agent", "--allow", "--approval-jwt", "--database", "--db-user", "--extra",
		"--log-level", "--machine-key", "--mode", "--namespace", "--param", "--permission", "--remote", "--repo",
		"--runtime", "--target",
	}
)

// beforeDash is the arguments that precede the first "--".
func beforeDash(args []string) []string {
	if i := slices.Index(args, "--"); i >= 0 {
		return args[:i]
	}
	return args
}

// CommandPath names the command a verb and its arguments select: the verb
// alone, or the verb and its subcommand for the groups that have one. Flags
// every command accepts are skipped; any other flag before the subcommand
// leaves the path at the verb alone.
func CommandPath(verb string, args []string) string {
	if !slices.Contains(groupVerbs, verb) {
		return verb
	}
	args = beforeDash(args)
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, hasValue := strings.Cut(a, "=")
		switch {
		case slices.Contains(persistentBoolFlags, name):
		case slices.Contains(persistentValueFlags, name):
			if !hasValue {
				i++
			}
		case strings.HasPrefix(a, "-"):
			return verb
		default:
			return verb + " " + a
		}
	}
	return verb
}

// RouteOf classifies a command line. The thin client and the daemon both call
// it, so the client never sends a command the daemon would refuse.
//
// Only the flags before a "--" count: what follows belongs to the child.
// "run --agent" starts an agent harness and never takes a daemon path.
// "run --dry-run" and "run --action" run no child, so the daemon executes them.
// A run line that cannot be read with certainty is a session request.
func RouteOf(verb string, args []string) Route {
	if verb == "run" {
		return routeRun(args)
	}
	path := CommandPath(verb, args)
	switch {
	case slices.Contains(valuePaths, path):
		return RouteValue
	case slices.Contains(execPaths, path):
		return RouteExec
	}
	// A group verb whose subcommand could not be located still returns values
	// when it names one of the value subcommands.
	if path == verb {
		for _, vp := range valuePaths {
			if v, sub, ok := strings.Cut(vp, " "); ok && v == verb && slices.Contains(beforeDash(args), sub) {
				return RouteValue
			}
		}
	}
	return RouteLocal
}

// routeRun reads a run command line with the flag semantics of the run command.
func routeRun(args []string) Route {
	flags := beforeDash(args)
	child := len(flags) < len(args)
	var dryRun bool
	var action, agent string
	for i := 0; i < len(flags); i++ {
		a := flags[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			continue
		}
		name, value, hasValue := strings.Cut(a, "=")
		switch {
		case slices.Contains(runBoolFlags, name):
			if name != "--dry-run" {
				continue
			}
			dryRun = true
			if hasValue {
				b, err := strconv.ParseBool(value)
				if err != nil {
					return RouteSession
				}
				dryRun = b
			}
		case slices.Contains(runValueFlags, name):
			if !hasValue {
				if i+1 >= len(flags) {
					return RouteSession
				}
				i++
				value = flags[i]
			}
			switch name {
			case "--action":
				action = value
			case "--agent":
				agent = value
			}
		case a == "-h":
		default:
			return RouteSession
		}
	}
	switch {
	case agent != "":
		return RouteLocal
	case dryRun, action != "" && !child:
		return RouteExec
	}
	return RouteSession
}

// hasFlag reports whether name (as --name or --name=value) is among the flags
// that precede "--". It does not know which flags take a value.
func hasFlag(args []string, name string) bool {
	for _, a := range beforeDash(args) {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}
