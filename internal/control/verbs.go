package control

import (
	"slices"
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

// CommandPath names the command a verb and its arguments select: the verb
// alone, or the verb and its subcommand for the groups that have one.
func CommandPath(verb string, args []string) string {
	if slices.Contains(groupVerbs, verb) && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return verb + " " + args[0]
	}
	return verb
}

// RouteOf classifies a command line. The thin client and the daemon both call
// it, so the client never sends a command the daemon would refuse.
//
// Only the flags before a "--" count: what follows belongs to the child.
// "run --agent" starts an agent harness and never takes a daemon path.
// "run --action" calls an action without a child, so the daemon executes it.
func RouteOf(verb string, args []string) Route {
	if verb == "run" {
		switch {
		case hasFlag(args, "--agent"):
			return RouteLocal
		case hasFlag(args, "--action"), hasFlag(args, "--dry-run"):
			return RouteExec
		}
		return RouteSession
	}
	path := CommandPath(verb, args)
	switch {
	case slices.Contains(valuePaths, path):
		return RouteValue
	case slices.Contains(execPaths, path):
		return RouteExec
	}
	return RouteLocal
}

// hasFlag reports whether name (as --name or --name=value) is among the flags
// that precede "--".
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}
