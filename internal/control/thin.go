package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
)

// IO carries the streams of a thin-client invocation.
type IO struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
}

// globalValueFlags take a separate value argument ahead of the verb.
var globalValueFlags = []string{"--log-level"}

// Handle serves a keylatch invocation through the daemon when one is reachable
// and the verb is one it serves. It reports false when the caller should act
// on local state instead.
func Handle(ctx context.Context, lookup llmcontext.Lookup, args []string, streams IO) (exitCode int, handled bool) {
	if lookup(LocalEnv) == "1" || slices.ContainsFunc(beforeDash(args), func(a string) bool { return a == "-h" || a == "--help" }) {
		return 0, false
	}
	global, verb, rest, ok := splitVerb(args)
	if !ok {
		return 0, false
	}
	if verb == "run" && hasFlag(rest, "--action") && remoteFlag(rest) {
		return 0, false
	}
	if verb == gitCredentialVerb {
		return runGitCredential(lookup, rest, streams), true
	}
	if verb == dockerCredentialVerb {
		return RunDockerCredential(lookup, rest, streams), true
	}
	route := RouteOf(verb, rest)
	if route == RouteLocal {
		return 0, false
	}
	client, err := NewClient(lookup)
	if err != nil {
		if errors.Is(err, ErrBrokerUnreachable) {
			fmt.Fprintf(streams.ErrOut, "keylatch: %v\n", err)
			return exitcode.OperationFailed, true
		}
		if !errors.Is(err, ErrNoDaemon) {
			return 0, false
		}
		// Nothing answered, so nothing has run: the command either goes to a
		// daemon started now or, if none answers, is left to the local path.
		if client = startDaemonFor(lookup, route, verb, rest, streams); client == nil {
			return 0, false
		}
	}

	if route == RouteSession {
		return runThroughDaemon(ctx, client, lookup, rest, streams), true
	}

	resp, err := client.ExecStream(global, verb, rest, streams)
	if err != nil {
		if errors.Is(err, ErrNoDaemon) {
			return 0, false
		}
		fmt.Fprintf(streams.ErrOut, "keylatch: daemon: %v\n", err)
		return exitcode.OperationFailed, true
	}
	if resp.Code == CodeRunLocally {
		return 0, false
	}
	return report(resp, streams), true
}

// StartDaemon starts the daemon for a command that would otherwise open the
// vault in this process, and returns once the daemon answers on the control
// socket. It returns ErrStartDeclined when this caller or machine is not one
// the daemon is started for; the command then runs locally. Nil means the
// command line is never routed to a new daemon.
var StartDaemon func(lookup llmcontext.Lookup, errOut io.Writer) error

// ErrStartDeclined is returned by StartDaemon when it does not start a daemon.
var ErrStartDeclined = errors.New("control: no daemon is started for this caller")

// startDaemonFor starts the daemon for a command that reads the vault, when the
// command line is one the daemon can run exactly as it would be run here, and
// returns a client for it. It returns nil, leaving the command to the local
// path, in every other case.
func startDaemonFor(lookup llmcontext.Lookup, route Route, verb string, rest []string, streams IO) *Client {
	if StartDaemon == nil || !readsVault(route, verb, rest) || hasFlag(rest, "--no-daemon-start") || BrokerInstalled(lookup) {
		return nil
	}
	// A daemon is never started on an agent's behalf, whatever StartDaemon would say.
	if llmcontext.Classify(lookup).Detected() {
		return nil
	}
	if route == RouteSession {
		// Flags the thin client cannot carry (--allow, --mode) keep the run local.
		if _, err := parseRunArgs(rest); err != nil {
			return nil
		}
	}
	if err := StartDaemon(lookup, streams.ErrOut); err != nil {
		if !errors.Is(err, ErrStartDeclined) {
			fmt.Fprintf(streams.ErrOut, "keylatch: %v; continuing without it\n", err)
		}
		return nil
	}
	// A bound socket is not a daemon: it must answer. When it does not, nothing has run
	// and the command is left to the local path.
	client, err := NewClient(lookup)
	if err != nil || client.Ping() != nil {
		return nil
	}
	return client
}

// readsVault reports that the command, run locally, opens the vault: a run that
// starts a child, run --action, and the connection views. run --dry-run and the
// other served verbs read no secret store.
func readsVault(route Route, verb string, rest []string) bool {
	switch route {
	case RouteSession:
		return true
	case RouteExec:
		if verb == "run" {
			return hasFlag(rest, "--action") && !hasFlag(rest, "--dry-run")
		}
		return slices.Contains([]string{"connection list", "connection show"}, CommandPath(verb, rest))
	}
	return false
}

// remoteFlag reports that a run --action names a remote broker, which the CLI runs
// itself over the network. Only a flag before "--" counts, and only for run --action:
// a command line that carries --remote elsewhere is still served as usual.
func remoteFlag(args []string) bool {
	for _, a := range args {
		switch {
		case a == "--":
			return false
		case a == "--remote" || strings.HasPrefix(a, "--remote="):
			return true
		}
	}
	return false
}

// report writes a daemon reply to the caller's streams and returns the exit code.
func report(resp Response, streams IO) int {
	_, _ = streams.Out.Write(resp.Stdout)
	_, _ = streams.ErrOut.Write(resp.Stderr)
	if resp.Error != "" {
		fmt.Fprintf(streams.ErrOut, "keylatch: %s\n", resp.Error)
	}
	if !resp.OK && resp.ExitCode == 0 {
		return exitcode.OperationFailed
	}
	return resp.ExitCode
}

// splitVerb separates the global flags that lead the command line from the
// verb and the arguments after it.
func splitVerb(args []string) (global []string, verb string, rest []string, ok bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return nil, "", nil, false
		case strings.HasPrefix(a, "-"):
			global = append(global, a)
			if slices.Contains(globalValueFlags, a) && i+1 < len(args) {
				i++
				global = append(global, args[i])
			}
		default:
			return global, a, args[i+1:], true
		}
	}
	return nil, "", nil, false
}

type runArgs struct {
	connection string
	command    []string
	runtime    string
	clean      bool
	extra      []string
	repository string
	perms      []string
	target     string
	dbUser     string
	database   string
}

var errRunUsage = errors.New("usage: keylatch run [--runtime <mode>] [--repo <owner/name>] [--permission <name>=<level>]... <connection> -- <command> [args...]")

func parseRunArgs(args []string) (runArgs, error) {
	var ra runArgs
	valueOf := func(i *int, name, a string) (string, error) {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s needs a value", name)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, _ := strings.Cut(a, "=")
		switch {
		case a == "--":
			ra.command = args[i+1:]
			if ra.connection == "" || len(ra.command) == 0 {
				return ra, errRunUsage
			}
			return ra, nil
		case name == "--runtime":
			v, err := valueOf(&i, name, a)
			if err != nil {
				return ra, err
			}
			ra.runtime = v
		case name == "--repo":
			v, err := valueOf(&i, name, a)
			if err != nil {
				return ra, err
			}
			ra.repository = v
		case name == "--target" || name == "--db-user" || name == "--database":
			v, err := valueOf(&i, name, a)
			if err != nil {
				return ra, err
			}
			switch name {
			case "--target":
				ra.target = v
			case "--db-user":
				ra.dbUser = v
			default:
				ra.database = v
			}
		case name == "--permission":
			v, err := valueOf(&i, name, a)
			if err != nil {
				return ra, err
			}
			ra.perms = append(ra.perms, v)
		case name == "--extra":
			v, err := valueOf(&i, name, a)
			if err != nil {
				return ra, err
			}
			for _, n := range strings.Split(v, ",") {
				n = strings.TrimSpace(n)
				if strings.HasPrefix(n, "KEYLATCH_") {
					return ra, errors.New("--extra cannot forward Keylatch configuration")
				}
				if n != "" {
					ra.extra = append(ra.extra, n)
				}
			}
		case a == "--clean-env":
			ra.clean = true
		case a == "--no-daemon-start":
		case strings.HasPrefix(a, "-"):
			return ra, fmt.Errorf("%s is not supported when running through the daemon", name)
		case ra.connection == "":
			ra.connection = a
		default:
			return ra, errRunUsage
		}
	}
	return ra, errRunUsage
}

// callerProxy is the proxy the caller's own environment names for HTTPS.
func callerProxy(lookup llmcontext.Lookup) string {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := lookup(name); v != "" {
			return v
		}
	}
	return ""
}

func runThroughDaemon(ctx context.Context, c *Client, lookup llmcontext.Lookup, args []string, streams IO) (code int) {
	ra, err := parseRunArgs(args)
	if err != nil {
		fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
		return exitcode.UserError
	}
	if ra.runtime == runner.ServiceRuntime {
		return runService(ctx, c, lookup, ra, streams)
	}
	if ra.runtime == string(runtime.RuntimeContained) {
		return runContained(ctx, c, lookup, ra, streams)
	}
	cwd, _ := os.Getwd()
	resp, err := c.RunSession(RunRequest{
		Connection:    ra.connection,
		Runtime:       ra.runtime,
		Command:       ra.command,
		CWD:           cwd,
		UpstreamProxy: callerProxy(lookup),
		Repository:    ra.repository,
		Permissions:   ra.perms,
		Target:        ra.target,
		DBUser:        ra.dbUser,
		Database:      ra.database,
	})
	if err != nil {
		fmt.Fprintf(streams.ErrOut, "keylatch run: daemon: %v\n", err)
		return exitcode.OperationFailed
	}
	if !resp.OK || resp.Session == nil {
		fmt.Fprintf(streams.ErrOut, "keylatch run: %s\n", resp.Error)
		if resp.ExitCode == 0 {
			return exitcode.OperationFailed
		}
		return resp.ExitCode
	}

	sess := resp.Session
	c.SetRun(sess.RunID)
	defer func() { _ = c.ReportExit(code) }()
	placeholder := sess.Runtime == string(runtime.RuntimePlaceholder)
	var addr, userinfo string
	var stop func()
	switch {
	case placeholder:
		defer func() { _ = c.EndSession(sess.ProxyID) }()
		addr, userinfo, stop, err = c.ForwardHTTPProxy(sess.ProxyID)
	case sess.Runtime == string(runtime.RuntimeAdapter):
		defer func() { _ = c.EndSession(sess.ProxyID) }()
		addr, stop, err = c.ForwardProxy(sess.ProxyID)
	default:
		addr, stop, err = c.Forward()
	}
	if err != nil {
		fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
		return exitcode.OperationFailed
	}
	defer stop()
	if sess.ProxyID != "" && sess.LeaseSeconds > 0 {
		stopRenewing := c.KeepLeased(sess.ProxyID, sess.LeaseKey, time.Duration(sess.LeaseSeconds)*time.Second, func() {
			fmt.Fprintln(streams.ErrOut, "keylatch run: the daemon ended this session; the command can no longer use its credentials")
		})
		defer stopRenewing()
	}

	session := sess.Env
	if helper := self(); helper != "" {
		usesHelper := false
		for i := range session.Set {
			if strings.Contains(session.Set[i].Value, runner.BinaryPlaceholder) {
				session.Set[i].Value = strings.ReplaceAll(session.Set[i].Value, runner.BinaryPlaceholder, shellQuote(helper))
				usesHelper = true
			}
		}
		if usesHelper {
			session.Set = append(session.Set, runner.EnvAssign{Name: "KEYLATCH_SOCKET", Value: c.Socket()})
		}
	}
	dockerBin, cleanDocker, err := withDockerConfig(&session, self())
	if err != nil {
		fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
		return exitcode.OperationFailed
	}
	defer cleanDocker()
	if dockerBin != "" && !slices.ContainsFunc(session.Set, func(e runner.EnvAssign) bool { return e.Name == "KEYLATCH_SOCKET" }) {
		session.Set = append(session.Set, runner.EnvAssign{Name: "KEYLATCH_SOCKET", Value: c.Socket()})
	}
	_, port, _ := net.SplitHostPort(addr)
	envAddr := addr
	if userinfo != "" {
		envAddr = userinfo + "@" + addr
	}
	for i := range session.Set {
		session.Set[i].Value = strings.ReplaceAll(session.Set[i].Value, runner.GatewayAddrPlaceholder, envAddr)
		session.Set[i].Value = strings.ReplaceAll(session.Set[i].Value, runner.AdapterPortPlaceholder, port)
	}
	if placeholder {
		bundle, cleanup, warn, err := writeCABundle(lookup, sess.CAPEM)
		if err != nil {
			fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
			return exitcode.OperationFailed
		}
		defer cleanup()
		if warn != nil {
			fmt.Fprintf(streams.ErrOut, "keylatch run: %v; only the session CA is trusted\n", warn)
		}
		for _, name := range sess.CAVars {
			session.Set = append(session.Set, runner.EnvAssign{Name: name, Value: bundle})
		}
	}

	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if sess.CredentialEndpoint != nil {
		env, cleanup, err := startCredentialEndpoint(ctx, sess.CredentialEndpoint)
		if err != nil {
			fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
			return exitcode.OperationFailed
		}
		defer cleanup()
		session.Set = append(session.Set, env...)
	}
	cmd := exec.CommandContext(ctx, ra.command[0], ra.command[1:]...) //nolint:gosec // G204: the child is the command the caller asked for, started inside the caller's own sandbox
	cmd.Env = session.Apply(os.Environ(), ra.clean, ra.extra)
	if dockerBin != "" {
		cmd.Env = prependPath(cmd.Env, dockerBin)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = streams.In, streams.Out, streams.ErrOut
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if code := exitErr.ExitCode(); code >= 0 {
				return code
			}
			return 128 + int(syscall.SIGINT)
		}
		fmt.Fprintf(streams.ErrOut, "keylatch run: %v\n", err)
		return 127
	}
	return 0
}

// self is the path of the running keylatch executable.
func self() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
