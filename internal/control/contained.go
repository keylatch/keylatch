package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/egress"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/redactor"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/runtime"
)

// containedMaxRun bounds one contained run unless the policy sets a shorter one.
const containedMaxRun = 30 * time.Minute

// ContainedConfig serves the contained runtime: the daemon starts the child in a Keylatch
// sandbox, hands it a placeholder for the credential and relays its output
// through a redactor. The egress side swaps the real value in, only toward the
// hosts and slots the connection binds. Without it the contained runtime is refused.
type ContainedConfig struct {
	Launcher contained.Launcher
	// Values returns the stored value of a connection's field. The caller wipes it.
	Values func(ctx context.Context, connection, field string) ([]byte, error)
	// StateDir holds each run's private directories. It must not be readable by
	// other users.
	StateDir string
	// Home is the absolute home directory of the account the daemon serves.
	// Without one the contained runtime is refused: the deny list and a policy's
	// ~ are that account's, and are never guessed from the daemon's own.
	Home string
	// NoLimits is set by a daemon whose launcher cannot apply per-run limits
	// (memory, processes); they are then left out of the plan and the approval.
	NoLimits bool
	// CallerPaths is set by a daemon that starts the sandbox as the caller
	// through a launcher of its own (the broker), whose files it cannot open. It
	// names the project and the caches by path, checks them against the deny
	// list as written, and leaves resolving them, and who owns the project, to
	// the launcher, which does it as the caller.
	CallerPaths bool
	// ReadOnly lists toolchain caches the sandbox may read in every run.
	ReadOnly []string
	// DenyPaths are host paths no run may touch, on top of the built-in list of
	// Keylatch state, SSH keys and cloud credentials.
	DenyPaths []string
	// Listen opens the egress socket the sandbox's forwarder connects to; nil
	// listens on a Unix socket at the path.
	Listen func(path string) (net.Listener, error)
	// Resolver and Dial replace DNS and the network for the egress proxy.
	Resolver egress.Resolver
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	// UpstreamRoots replaces the system roots when verifying the provider
	// certificates of substituted connections.
	UpstreamRoots *x509.CertPool
	// Report describes what the host allows; it is quoted in refusals.
	Report func() contained.Report
}

// ApprovalRequest is everything one approval is bound to. An approval for one
// argv, runtime, host set or lifetime never applies to another.
type ApprovalRequest struct {
	Connection string
	Runtime    runtime.RuntimeMode
	Argv       []string
	Hosts      []string
	TTL        time.Duration
	Caller     Kind
	// Plan is the human-readable plan the approver shows.
	Plan string
	// Project is the directory a contained run may write.
	Project string
	// Notify tells the waiting caller what to do, for example which command
	// answers the approval. It is nil when the caller has no stream.
	Notify func(string)
}

// ArgvDigest is the SHA-256 of the exact argv.
func (a ApprovalRequest) ArgvDigest() string { return digest(a.Argv...) }

// Approver obtains approval for a run, returning an identifier that is audited.
type Approver func(ctx context.Context, req ApprovalRequest) (id string, err error)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// passthroughEnv are the client variables forwarded to a contained child
// without being asked for: terminal and locale settings.
var passthroughEnv = []string{"TERM", "COLORTERM", "LANG", "TZ", "NO_COLOR", "FORCE_COLOR", "CI"}

type refusal struct {
	code string
	exit int
	msg  string
}

type containedPlan struct {
	tmpl     registry.ConnectionTemplate
	roots    []byte
	hosts    []string
	project  string
	spec     contained.Spec
	maxRun   time.Duration
	approval string
}

// denyList is every host path a contained run must never be given, whatever
// the policy or the caller asks for: Keylatch state and run directories, SSH
// keys, cloud and container credentials, browser profiles and the agents' own
// configuration.
func (s *Server) denyList(extra ...string) []string {
	list := append([]string{paths.ConfigDir(s.cfg.Env)}, extra...)
	if home := s.homeDir(); home != "" {
		list = append(list, contained.CredentialDirs(home)...)
	}
	if s.cfg.Contained != nil {
		list = append(list, s.cfg.Contained.DenyPaths...)
		list = append(list, s.cfg.Contained.StateDir)
	}
	return slices.DeleteFunc(list, func(p string) bool { return p == "" })
}

// homeDir is the home directory whose credentials a run must not reach: the
// account the server works for, as its configuration names it. It is never
// taken from the daemon's own environment, which under the broker is another
// account's. The broker reads the account's home once, when it first serves the
// user, and keeps it until it restarts.
func (s *Server) homeDir() string {
	if cc := s.cfg.Contained; cc != nil && filepath.IsAbs(cc.Home) {
		return cc.Home
	}
	return ""
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// reaches reports whether a bind of path would expose dir: path is dir, below
// it, or an ancestor that contains it.
func reaches(path, dir string) bool { return within(path, dir) || within(dir, path) }

// reachesEntry is reaches against a deny list entry as written and as it
// resolves: a path the launcher resolves is only cleaned here, so it may be
// spelled through a link (/var for /private/var) the entry is not.
func reachesEntry(path, entry string) bool {
	if reaches(path, entry) {
		return true
	}
	resolved, err := realPathLoose(entry)
	return err == nil && reaches(path, resolved)
}

// realPathLoose resolves the longest part of p that exists, and keeps the rest
// as written, so an entry that is not there yet is still named through the links
// of the directories that are.
func realPathLoose(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for cur := abs; ; cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest), nil
		}
		if cur == filepath.Dir(cur) {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

// cleanOrReal is p resolved, or only cleaned where the launcher resolves it.
func cleanOrReal(cc *ContainedConfig, p string) (string, error) {
	if cc.CallerPaths {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("%s is not absolute", p)
		}
		return filepath.Clean(p), nil
	}
	return realPath(p)
}

func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// unservedField names a required secret field the template injects that no
// slot carries on the wire, and why the contained runtime cannot serve it: a
// protocol adapter carries it, or only the tool itself could use the value.
func unservedField(tmpl registry.ConnectionTemplate, b registry.Binding) (field, why string, found bool) {
	for _, rule := range tmpl.InjectionRules {
		if slices.ContainsFunc(b.Slots, func(s registry.Slot) bool { return s.Field == rule.Source }) && !b.OptIn(rule.Source) {
			continue
		}
		if !slices.ContainsFunc(tmpl.SecretFields, func(f registry.SecretField) bool { return f.Name == rule.Source && f.Required && f.Sensitive }) {
			continue
		}
		if b.OptIn(rule.Source) {
			return rule.Source, "its slot is opt-in and a contained run issues no opt-in placeholders", true
		}
		if b.Adapter.Kind != "" && b.Adapter.Field == rule.Source {
			return rule.Source, "a protocol adapter carries it, and the contained runtime does not run protocol adapters; use the adapter runtime", true
		}
		return rule.Source, "only the tool itself could use it (request signing or verification, certificate pinning), and the contained runtime hands the child placeholders only, substituting values on the wire", true
	}
	return "", "", false
}

// planContained validates a request and prepares the sandbox, without starting
// anything or reading a secret.
func (s *Server) planContained(ctx context.Context, kind Kind, rr *RunRequest) (*containedPlan, *refusal) {
	deny := func(code string, exit int, format string, a ...any) (*containedPlan, *refusal) {
		return nil, &refusal{code, exit, fmt.Sprintf(format, a...)}
	}
	cc := s.cfg.Contained
	if (cc == nil || cc.Launcher == nil || cc.Values == nil) && s.cfg.ContainedUnavailable != "" {
		return deny(CodeUnavailable, exitcode.RuntimeNotAvailable, "the contained runtime is not available: %s", s.cfg.ContainedUnavailable)
	}
	if cc == nil || cc.Launcher == nil || cc.Values == nil {
		return deny(CodeUnavailable, exitcode.RuntimeNotAvailable, "the contained runtime is not available: this daemon has no sandbox launcher")
	}
	if rr == nil || rr.Connection == "" || len(rr.Command) == 0 {
		return deny(CodeBadRequest, exitcode.UserError, "a connection and a command are required")
	}
	if rr.Runtime != "" && rr.Runtime != string(runtime.RuntimeContained) {
		return deny(CodeBadRequest, exitcode.UserError, "the contained runtime does not take the %s runtime", rr.Runtime)
	}
	for _, a := range rr.Command {
		if strings.ContainsRune(a, 0) {
			return deny(CodeBadRequest, exitcode.UserError, "argument contains a NUL byte")
		}
	}
	tmpl, err := s.template(ctx, rr.Connection)
	if err != nil {
		return deny(CodeNotFound, exitcode.Missing, "unknown connection %q", rr.Connection)
	}
	if tmpl.Unavailable != "" {
		return deny(CodeUnavailable, exitcode.RuntimeNotAvailable, "connection %q is unavailable: %s", rr.Connection, tmpl.Unavailable)
	}
	if len(tmpl.InjectionRules) == 0 {
		return deny(CodeBadRequest, exitcode.UserError, "connection %q declares no environment variables to inject", rr.Connection)
	}
	if len(tmpl.MintedFields) > 0 {
		return deny(CodeRefused, exitcode.PolicyDeny, "connection %q mints its credential, which only the placeholder runtime delivers", rr.Connection)
	}
	b, ok := tmpl.Binding()
	if !ok || len(b.Slots) == 0 {
		return deny(CodeRefused, exitcode.PolicyDeny, "connection %q declares no host bindings, so the contained runtime cannot hand the child a placeholder for it", rr.Connection)
	}
	if field, why, found := unservedField(tmpl, b); found {
		return deny(CodeRefused, exitcode.PolicyDeny, "connection %q cannot run contained: its required %s value does not reach the wire through a placeholder, because %s", rr.Connection, field, why)
	}
	roots, err := systemRoots(s.cfg.Env)
	if err != nil {
		return deny(CodeUnavailable, exitcode.OperationFailed, "the contained runtime needs the system root certificates for the child's CA bundle: %v", err)
	}
	dec, f := s.gateRuntime(ctx, kind, rr, runtime.RuntimeContained, true)
	if f != nil {
		return nil, f
	}
	if s.homeDir() == "" {
		return deny(CodeUnavailable, exitcode.RuntimeNotAvailable, "the contained runtime does not know the home directory of the account it serves")
	}
	if rr.CWD == "" {
		return deny(CodeBadRequest, exitcode.UserError, "the working directory is required")
	}
	var project string
	var pdev, pino uint64
	if cc.CallerPaths {
		if !filepath.IsAbs(rr.CWD) {
			return deny(CodeBadRequest, exitcode.UserError, "the working directory must be an absolute path")
		}
		if project = filepath.Clean(rr.CWD); project == "/" {
			return deny(CodeRefused, exitcode.PolicyDeny, "%s cannot be the project of a contained run", project)
		}
	} else {
		var err error
		if project, err = realPath(rr.CWD); err != nil {
			return deny(CodeBadRequest, exitcode.UserError, "working directory: %v", err)
		}
		if info, err := os.Stat(project); err != nil || !info.IsDir() || project == "/" {
			return deny(CodeRefused, exitcode.PolicyDeny, "%s cannot be the project of a contained run", project)
		}
		pdev, pino = contained.FileIdentity(project)
	}
	vars := s.pathVars(project)
	policyDeny := expandPaths(dec.FSDeny, vars)
	denied := s.denyList(policyDeny...)
	for _, d := range denied {
		if reachesEntry(project, d) {
			return deny(CodeRefused, exitcode.PolicyDeny, "%s is not available to contained runs (it reaches %s)", project, d)
		}
	}
	// A write list that expands to nothing allows nothing; it does not lift the
	// limit.
	if len(dec.FSWrite) > 0 && !connpolicy.WithinAny(project, expandPaths(dec.FSWrite, vars)) {
		return deny(CodeRefused, exitcode.PolicyDeny, "policy does not allow writes under %s", project)
	}
	if dec.HostWriteRestricted && !connpolicy.WithinAny(project, expandPaths(dec.HostWrite, vars)) {
		return deny(CodeRefused, exitcode.PolicyDeny, "the host sandbox does not allow writes under %s", project)
	}
	readOnly, err := s.readOnlyPaths(cc, expandPaths(dec.FSRead, vars), policyDeny)
	if err != nil {
		return deny(CodeRefused, exitcode.PolicyDeny, "%v", err)
	}

	var hosts []string
	if b, ok := tmpl.Binding(); ok {
		hosts = connpolicy.IntersectHostsIfAny(b.Hosts, dec.Hosts)
	}
	hosts = append(hosts, dec.EgressAllow...)
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)

	maxRun := containedMaxRun
	if dec.MaxTTL > 0 {
		maxRun = min(maxRun, dec.MaxTTL)
	}
	return &containedPlan{
		tmpl: tmpl, roots: roots, hosts: hosts, project: project, maxRun: maxRun, approval: dec.Approval,
		spec: contained.Spec{
			Argv: rr.Command, Project: project, ReadOnly: readOnly, ProjectDev: pdev, ProjectIno: pino, Deny: denied,
			Limits: runLimits(cc),
			TTY:    rr.TTY,
		},
	}, nil
}

// runLimits are the limits a run is given, or none where the launcher cannot
// apply them: a limit that is not applied must not appear in the plan or the
// approval that says what the run gets.
func runLimits(cc *ContainedConfig) contained.Limits {
	if cc.NoLimits {
		return contained.Limits{}
	}
	return contained.Limits{MemoryBytes: 4 << 30, PIDs: 1024}
}

// readOnlyPaths is the daemon's list of toolchain caches plus the policy's read
// paths, each resolved and checked against the deny list.
func (s *Server) readOnlyPaths(cc *ContainedConfig, policyRead, policyDeny []string) ([]string, error) {
	var out []string
	for _, p := range slices.Concat(cc.ReadOnly, policyRead) {
		resolved, err := cleanOrReal(cc, p)
		if err != nil {
			continue
		}
		for _, d := range s.denyList(policyDeny...) {
			if reachesEntry(resolved, d) {
				return nil, fmt.Errorf("policy allows reading %s, which holds credentials and is never mounted", p)
			}
		}
		out = append(out, resolved)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// caBundlePath is where the run's CA bundle sits inside the child's home.
const caBundlePath = ".keylatch/ca-bundle.pem"

// foldedEnvNames is true where environment names ignore case, so a caller's
// lower-case spelling of a variable is the same variable.
var foldedEnvNames = goruntime.GOOS == "windows"

// containedEnv builds the child's whole environment. Nothing of the caller's
// carries over except terminal settings and names it asked for. The session's
// changes replace every credential variable by its placeholder and point
// traffic at the forwarder and the CA variables at the bundle in the home.
// Where names ignore case every comparison does too, so no spelling of a name
// the daemon sets or removes survives beside it.
func containedEnv(rr *RunRequest, sess runner.SessionEnv, home string) []string {
	key := func(name string) string {
		if foldedEnvNames {
			return strings.ToUpper(name)
		}
		return name
	}
	type entry struct{ name, value string }
	set := map[string]entry{}
	put := func(name, value string) { set[key(name)] = entry{name, value} }
	put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	put("HOME", home)
	put("TMPDIR", "/tmp")
	for _, e := range rr.Env {
		name, value, ok := strings.Cut(e, "=")
		if !ok || !envName.MatchString(name) {
			continue
		}
		k := key(name)
		if strings.HasPrefix(k, key("KEYLATCH_")) {
			continue
		}
		passthrough := slices.ContainsFunc(passthroughEnv, func(p string) bool { return key(p) == k }) || strings.HasPrefix(k, key("LC_"))
		if passthrough || (k != key("PATH") && k != key("HOME") && !strings.HasSuffix(strings.ToUpper(name), "_PROXY")) {
			put(name, value)
		}
	}
	for _, name := range sess.Strip {
		delete(set, key(name))
	}
	for _, a := range sess.Set {
		put(a.Name, a.Value)
	}
	bundle := path.Join(home, caBundlePath)
	for _, name := range runner.CABundleVars {
		put(name, bundle)
	}
	put("KEYLATCH_RUNTIME", string(runtime.RuntimeContained))
	env := make([]string, 0, len(set))
	for _, e := range set {
		env = append(env, e.name+"="+e.value)
	}
	slices.Sort(env)
	return env
}

// caBundle is the system roots followed by the session CA, so tools still trust
// the hosts the egress proxy tunnels untouched.
func caBundle(roots, sessionPEM []byte) []byte {
	return append(append(bytes.TrimRight(roots, "\n"), '\n'), sessionPEM...)
}

type valuesResolver func(ctx context.Context, connection, field string) ([]byte, error)

func (f valuesResolver) Resolve(ctx context.Context, connection, field string) ([]byte, error) {
	return f(ctx, connection, field)
}

// planDigest identifies the sandbox a run was given without exposing its
// environment: the command, project, paths, hosts and limits.
func planDigest(p *containedPlan) string {
	parts := slices.Concat(p.spec.Argv, []string{"--", p.project}, p.spec.ReadOnly, []string{"--"}, p.hosts)
	parts = append(parts, fmt.Sprint(p.spec.Limits), fmt.Sprint(p.spec.TTY != nil))
	return digest(parts...)
}

func hostList(hosts []string) string {
	if len(hosts) == 0 {
		return "none"
	}
	return strings.Join(hosts, ", ")
}

// containedRun serves one OpContained request: it decides, starts the sandbox
// and relays its output until the child ends.
func (s *Server) containedRun(ctx context.Context, conn Conn, r *bufio.Reader, res callerkind.Result, req Request) {
	kind := res.Kind
	rr := req.Run
	// Before the person is asked to approve, a credential is read or a sandbox
	// is prepared.
	if err := s.auditReady(); err != nil {
		_ = writeFrame(conn, auditRefusal(Response{Kind: kind}, err))
		return
	}
	d := decision{op: string(OpContained), res: res, child: childInDaemon, runtime: runtime.RuntimeContained}
	if rr != nil {
		d.connection, d.argv, d.cwd = rr.Connection, rr.Command, rr.CWD
	}
	var mu sync.Mutex
	send := func(resp Response) {
		mu.Lock()
		defer mu.Unlock()
		_ = writeFrame(conn, resp)
	}
	finish := func(resp Response, outcome audit.Outcome) {
		resp.Kind = kind
		if err := s.record(ctx, d, outcome); err != nil {
			resp = auditRefusal(resp, err)
		}
		send(resp)
	}
	refuse := func(f refusal) {
		d.reason = f.msg
		finish(Response{Code: f.code, ExitCode: f.exit, Error: f.msg}, audit.OutcomeDenied)
	}

	plan, f := s.planContained(ctx, kind, rr)
	if f != nil {
		refuse(*f)
		return
	}
	d.hosts = plan.hosts
	d.sandbox = planDigest(plan)

	notify := func(msg string) { send(Response{Kind: kind, More: true, Stderr: []byte(msg)}) }
	if err := s.approveContained(ctx, kind, rr, plan, &d, notify); err != nil {
		refuse(*err)
		return
	}

	var values [][]byte
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	for _, rule := range plan.tmpl.InjectionRules {
		v, err := s.cfg.Contained.Values(ctx, rr.Connection, rule.Source)
		if err != nil {
			refuse(refusal{CodeUnavailable, exitcode.OperationFailed, fmt.Sprintf("could not read %s.%s from the store", rr.Connection, rule.Source)})
			return
		}
		values = append(values, v)
	}
	decoys, err := canary.NewSet(rr.Connection)
	if err != nil {
		refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not prepare the sandbox: " + err.Error()})
		return
	}
	for _, v := range decoys.Values {
		values = append(values, []byte(v))
	}
	// The child never holds these values; the matcher is for what it prints.
	matcher := redactor.NewMatcher(values...)
	decoyed := redactor.NewMatcher(stringBytes(decoys.Values)...)

	runDir, err := s.newRunDir()
	if err != nil {
		refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not prepare the sandbox: " + err.Error()})
		return
	}
	defer func() { _ = os.RemoveAll(runDir) }()
	egressDir, rootDir := filepath.Join(runDir, "e"), filepath.Join(runDir, "r")
	for _, p := range []string{egressDir, rootDir} {
		if err := os.Mkdir(p, 0o700); err != nil {
			refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not prepare the sandbox: " + err.Error()})
			return
		}
	}

	d.runID = newRunID()
	if err := s.record(ctx, d, audit.OutcomeOK); err != nil {
		send(auditRefusal(Response{Kind: kind}, err))
		return
	}

	runCtx, cancel := context.WithTimeout(ctx, plan.maxRun)
	defer cancel()
	var tripped atomic.Bool
	// The first request that carries a decoy ends the run: nothing legitimate
	// holds one, so everything after it is suspect.
	onCanary := func(host, where string) {
		if tripped.CompareAndSwap(false, true) {
			// The decoy may be the host name itself; it is never logged.
			s.emitCanaryTripped(ctx, d, string(decoyed.Redact([]byte(host))), where)
			cancel()
		}
	}
	proxy := &egress.Proxy{
		Policy:   egress.Policy{Allow: plan.hosts},
		Resolver: s.cfg.Contained.Resolver,
		Dial:     endsWith(runCtx, s.cfg.Contained.Dial),
		OnDeny: func(host, reason string) {
			s.emitEgressDenied(ctx, rr.Connection, host, reason)
		},
		Canary:   decoyed.Contains,
		OnCanary: onCanary,
	}
	mgr, err := placeholder.NewManager(placeholder.Config{
		Resolver: valuesResolver(s.cfg.Contained.Values), Audit: s.cfg.Audit, TTL: plan.maxRun,
		Upstream: placeholder.Upstream{Roots: s.cfg.Contained.UpstreamRoots, Dial: proxy.DialContext},
	})
	if err != nil {
		refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not prepare the placeholder session: " + err.Error()})
		return
	}
	defer mgr.Close()
	sess, err := mgr.Open(placeholder.OpenRequest{Template: plan.tmpl, Decoys: &decoys, OnCanary: onCanary})
	if err != nil {
		refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not open a placeholder session: " + err.Error()})
		return
	}
	router := contained.Router{Proxy: proxy, Session: sess}
	listen := s.cfg.Contained.Listen
	if listen == nil {
		listen = func(path string) (net.Listener, error) { return net.Listen("unix", path) }
	}
	ln, err := listen(filepath.Join(egressDir, contained.EgressSocket))
	if err != nil {
		s.recordExit(ctx, d.op, "", d.runID, exitcode.OperationFailed, time.Now(), 0, "sandbox egress socket")
		send(Response{Kind: kind, Code: CodeUnavailable, ExitCode: exitcode.OperationFailed, Error: "could not open the sandbox egress socket: " + err.Error()})
		return
	}
	// Everything the run holds ends with it: the socket, the connections already
	// accepted (a tunnel or a swapped session a command left open) and, by the
	// manager, the placeholder session.
	var open connSet
	defer func() {
		cancel()
		open.closeAll()
	}()
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.serve(c, router.ServeConn)
		}
	}()

	spec := plan.spec
	// A launcher whose forwarder shares the host's loopback gets a port of its
	// own, so runs overlap; one with a network namespace keeps the fixed port.
	spec.ProxyPort = contained.DefaultProxyPort
	proxyAuth := ""
	if ll, ok := s.cfg.Contained.Launcher.(contained.LoopbackLauncher); ok {
		pl, err := ll.ListenProxy()
		if err != nil {
			refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not open the sandbox proxy listener: " + err.Error()})
			return
		}
		defer func() { _ = pl.Close() }()
		spec.ProxyListener, spec.ProxyPort = pl, pl.Addr().(*net.TCPAddr).Port
		// Every account of the machine can connect to a loopback port, so the
		// forwarder wants the run's own password, which the child's proxy
		// settings carry.
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			refuse(refusal{CodeUnavailable, exitcode.OperationFailed, "could not prepare the sandbox: " + err.Error()})
			return
		}
		spec.ProxyToken = hex.EncodeToString(raw[:])
		proxyAuth = "keylatch:" + spec.ProxyToken + "@"
	}
	sessEnv := runner.PlaceholderSessionEnv(plan.tmpl, sess.Placeholders(), fmt.Sprintf("http://%s127.0.0.1:%d", proxyAuth, spec.ProxyPort))
	spec.Env = containedEnv(rr, sessEnv, contained.DefaultHome)
	spec.Honey = append(spec.Honey, contained.HoneyFile{Path: caBundlePath, Content: string(caBundle(plan.roots, sess.CAPEM()))})
	for name, v := range decoys.Env {
		spec.Env = append(spec.Env, name+"="+v)
	}
	for _, f := range decoys.Files {
		spec.Honey = append(spec.Honey, contained.HoneyFile{Path: f.Path, Content: f.Content})
	}
	spec.EgressDir, spec.RootDir, spec.Dir, spec.Caller = egressDir, rootDir, plan.project, conn

	// Where the sandbox starts as the caller, the daemon cannot read the caller's
	// project: the process that acts as the caller scans it, given tags of the
	// values and never a value.
	var snapshot *redactor.Snapshot
	var snapErr error
	if s.cfg.Contained.CallerPaths {
		if lp, err := s.newLeadPlan(values); err != nil {
			snapErr = err
		} else {
			spec.Scan = &lp
		}
	} else {
		snapshot, snapErr = redactor.TakeSnapshot(plan.project)
		// A project the daemon cannot see reads as an empty one, so it is looked at.
		if _, err := os.Stat(plan.project); err != nil && snapErr == nil {
			snapErr = err
		}
	}
	if snapErr != nil {
		d.leakScan = "unavailable"
	}
	begun := time.Now()
	child, err := s.cfg.Contained.Launcher.Start(spec)
	if err != nil {
		msg := "could not start the sandbox: " + err.Error()
		if s.cfg.Contained.Report != nil {
			if missing := s.cfg.Contained.Report().Missing(); len(missing) > 0 {
				msg += " (missing: " + strings.Join(missing, "; ") + ")"
			}
		}
		s.recordExit(ctx, d.op, "", d.runID, exitcode.RuntimeNotAvailable, begun, 0, "sandbox unavailable")
		send(Response{Kind: kind, Code: CodeUnavailable, ExitCode: exitcode.RuntimeNotAvailable, Error: msg})
		return
	}
	if err := writeFrame(conn, Response{OK: true, Kind: kind, More: true, Session: &Session{Runtime: string(runtime.RuntimeContained), RunID: d.runID, TTLSeconds: int(plan.maxRun.Seconds())}}); err != nil {
		child.Kill()
		_, _ = child.Wait()
		return
	}
	if snapErr != nil {
		send(Response{Kind: kind, More: true, Stderr: []byte("keylatch: the files the command writes are not scanned for the credential: " + snapErr.Error() + "\n")})
	}

	var relayed, redactions atomic.Int64
	var wg sync.WaitGroup
	drain := func(src io.Reader, stderr bool) {
		defer wg.Done()
		if src == nil {
			return
		}
		fw := &frameWriter{conn: conn, mu: &mu, stderr: stderr, n: &relayed, cancel: cancel}
		rw := matcher.NewWriter(fw)
		_, _ = io.Copy(rw, src)
		_ = rw.Close()
		redactions.Add(int64(rw.Matches()))
		if c, ok := src.(io.Closer); ok {
			_ = c.Close()
		}
	}
	wg.Add(2)
	go drain(child.Stdout(), false)
	go drain(child.Stderr(), true)
	go s.feedContained(r, child, cancel)
	go func() {
		<-runCtx.Done()
		child.Kill()
	}()

	code, waitErr := child.Wait()
	cancel()
	wg.Wait()
	_ = child.Stdin().Close()

	resp := Response{Kind: kind, OK: code == 0 && waitErr == nil, ExitCode: code}
	if waitErr != nil {
		resp.Code, resp.Error, resp.ExitCode = CodeUnavailable, "sandbox: "+waitErr.Error(), exitcode.OperationFailed
	}
	reason := ""
	var findings []redactor.Finding
	incomplete := false
	switch {
	case spec.Scan != nil:
		var status scanStatus
		findings, status, snapErr = leadFindings(child, *spec.Scan, matcher, plan.project)
		switch status {
		case scanUnavailable:
			d.leakScan = "unavailable"
			send(Response{Kind: kind, More: true, Stderr: []byte("keylatch: the files the command wrote are not scanned for the credential: " + snapErr.Error() + "\n")})
		case scanIncomplete:
			d.leakScan = "incomplete"
			incomplete = true
		}
	case snapErr == nil:
		var scanErr error
		findings, scanErr = matcher.ScanChanged(snapshot, redactor.ScanReport)
		if scanErr != nil {
			d.leakScan = "incomplete"
			incomplete, snapErr = true, scanErr
		}
	}
	if incomplete && len(findings) == 0 && waitErr == nil {
		// What a run writes can make the scan fail to cover it, so a scan that did
		// not is treated as the leak it could be hiding.
		resp.OK, resp.ExitCode, resp.Code = false, exitcode.PolicyDeny, CodeRefused
		resp.Error = "the files could not all be scanned for the credential (" + snapErr.Error() + ")"
		reason = "scan_incomplete"
	}
	if len(findings) > 0 {
		s.emitLeakSuspected(ctx, d, len(findings))
		resp.OK, resp.ExitCode, resp.Code = false, exitcode.PolicyDeny, CodeRefused
		resp.Error = fmt.Sprintf("a secret value (or an encoding of it) was written to %d file(s) under %s; see %s", len(findings), plan.project, findingPaths(findings, plan.project))
		reason = "leak_suspected"
	}
	if tripped.Load() {
		resp.OK, resp.ExitCode, resp.Code = false, exitcode.SecurityBlock, CodeRefused
		resp.Error = "a canary credential was sent out of the sandbox; the run was ended"
		reason = "canary_tripped"
	}
	// The exit is audited before the final frame so a client that has seen
	// the end of the run can rely on the record being there.
	s.recordContainedExit(ctx, d, begun, resp.ExitCode, relayed.Load(), redactions.Load(), reason)
	mu.Lock()
	_ = writeFrame(conn, resp)
	mu.Unlock()
}

// newLeadPlan is the plan the process that acts as the caller scans with: tags
// of the values, under the server's key.
func (s *Server) newLeadPlan(values [][]byte) (redactor.LeadPlan, error) {
	s.leadBaseOnce.Do(func() {
		for s.leadBase < 2 || s.leadBase >= 1<<61-1 {
			var raw [8]byte
			if _, s.leadBaseErr = rand.Read(raw[:]); s.leadBaseErr != nil {
				return
			}
			s.leadBase = binary.BigEndian.Uint64(raw[:]) & (1<<61 - 1)
		}
	})
	if s.leadBaseErr != nil {
		return redactor.LeadPlan{}, fmt.Errorf("draw the key of the scan: %w", s.leadBaseErr)
	}
	return redactor.NewLeadPlan(values, s.leadBase)
}

// scanStatus is how far a scan of the project got.
type scanStatus int

const (
	scanDone scanStatus = iota
	// scanUnavailable is a scan that could not look at the project.
	scanUnavailable
	// scanIncomplete is a scan that did not cover what the run wrote, or whose
	// report cannot be trusted to have.
	scanIncomplete
)

// leadFindings confirms what the scan of the project reported against the
// values, which only this process holds. The report is the launcher's, and the
// launcher is a process of the user's own account: it is held to the plan's
// bounds before anything in it is compared with a value, and a hit counts only
// where the plan says a value would start. What it held is confirmed before the
// scan is called short.
func leadFindings(child contained.Child, plan redactor.LeadPlan, matcher *redactor.Matcher, project string) ([]redactor.Finding, scanStatus, error) {
	scanner, ok := child.(contained.LeakScanner)
	if !ok {
		return nil, scanUnavailable, errors.New("the sandbox does not scan the project")
	}
	rep := scanner.LeakScan()
	if rep == nil {
		return nil, scanIncomplete, errors.New("the sandbox reported no scan")
	}
	total := 0
	broken := len(rep.Hits) > plan.MaxCandidates || len(rep.Unscanned) > redactor.MaxUnscanned || len(rep.Unreadable) > redactor.MaxUnscanned
	for _, h := range rep.Hits {
		total += len(h.Data) + len(h.Path)
		broken = broken || len(h.Data) > plan.Take
	}
	for _, p := range append(slices.Clone(rep.Unscanned), rep.Unreadable...) {
		total += len(p)
	}
	if broken || total > plan.MaxBytes {
		return nil, scanIncomplete, errors.New("the report of the scan is larger than the plan allows")
	}
	var out []redactor.Finding
	seen := map[string]bool{}
	add := func(f redactor.Finding) {
		if !seen[f.Path] {
			seen[f.Path] = true
			out = append(out, f)
		}
	}
	for _, h := range rep.Hits {
		if plan.Confirm(matcher, h.Data, h.Name) {
			add(redactor.Finding{Path: filepath.Join(project, filepath.FromSlash(h.Path)), Name: h.Name})
		}
	}
	for _, p := range rep.Unscanned {
		add(redactor.Finding{Path: filepath.Join(project, filepath.FromSlash(p)), Unscanned: true})
	}
	switch {
	case rep.Unavailable != "":
		return out, scanUnavailable, errors.New(rep.Unavailable)
	case len(rep.Unreadable) > 0:
		return out, scanIncomplete, fmt.Errorf("the scan could not read %s", strings.Join(rep.Unreadable, ", "))
	case rep.Incomplete:
		return out, scanIncomplete, errors.New("the scan stopped at its limits before looking at every file")
	}
	return out, scanDone, nil
}

func (s *Server) recordContainedExit(ctx context.Context, d decision, begun time.Time, exit int, relayed, redactions int64, reason string) {
	if s.cfg.Audit == nil {
		return
	}
	extra := map[string]any{
		"run_id": d.runID, "op": d.op, "exit": exit, "duration_ms": time.Since(begun).Milliseconds(),
		"bytes_relayed": relayed, "redactions": redactions,
	}
	if reason != "" {
		extra["reason"] = reason
	}
	if d.leakScan != "" {
		extra["leak_scan"] = d.leakScan
	}
	outcome := audit.OutcomeOK
	if exit != 0 {
		outcome = audit.OutcomeError
	}
	logAuditLoss("run.exited", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionRunExited, Outcome: outcome, Extra: extra}))
}

func (s *Server) emitEgressDenied(ctx context.Context, connection, host, reason string) {
	if s.cfg.Audit == nil {
		return
	}
	logAuditLoss("egress.denied", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionEgressDenied, Outcome: audit.OutcomeDenied, Extra: map[string]any{
		"provider": connection, "host": host, "reason": reason,
	}}))
}

func (s *Server) emitCanaryTripped(ctx context.Context, d decision, host, where string) {
	if s.cfg.Audit == nil {
		return
	}
	logAuditLoss("canary.tripped", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionCanaryTripped, Outcome: audit.OutcomeDenied, Extra: map[string]any{
		"run_id": d.runID, "connection": d.connection, "caller_kind": string(d.res.Kind), "host": host, "where": where,
	}}))
}

func stringBytes(in []string) [][]byte {
	out := make([][]byte, len(in))
	for i, v := range in {
		out[i] = []byte(v)
	}
	return out
}

func (s *Server) emitLeakSuspected(ctx context.Context, d decision, files int) {
	if s.cfg.Audit == nil {
		return
	}
	logAuditLoss("contained.leak_suspected", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionContainedLeakSuspected, Outcome: audit.OutcomeDenied, Extra: map[string]any{
		"run_id": d.runID, "connection": d.connection, "caller_kind": string(d.res.Kind), "files": files,
	}}))
}

func findingPaths(fs []redactor.Finding, root string) string {
	var out []string
	for i, f := range fs {
		if i == 5 {
			out = append(out, fmt.Sprintf("and %d more", len(fs)-5))
			break
		}
		rel, err := filepath.Rel(root, f.Path)
		if err != nil {
			rel = f.Path
		}
		out = append(out, rel)
	}
	return strings.Join(out, ", ")
}

func (s *Server) newRunDir() (string, error) {
	base := s.cfg.Contained.StateDir
	if base == "" {
		return "", errors.New("no state directory is configured")
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, "r")
}

// feedContained applies the client's stdin, resize and signal frames to the
// child. A client that goes away ends the run.
func (s *Server) feedContained(r *bufio.Reader, child contained.Child, cancel context.CancelFunc) {
	for {
		var c Chunk
		if err := readFrame(r, &c, maxFrame); err != nil {
			cancel()
			return
		}
		switch {
		case c.Resize != nil:
			_ = child.Resize(c.Resize.Rows, c.Resize.Cols)
		case c.Signal != 0:
			_ = child.Signal(c.Signal)
		case c.EOF:
			_ = child.Stdin().Close()
		case len(c.Data) > 0:
			if _, err := child.Stdin().Write(c.Data); err != nil {
				_ = child.Stdin().Close()
			}
		}
	}
}

// approveContained decides whether the run needs an approval and obtains it.
// Agent and host callers need one unless the policy approves the exact command
// in advance; the approval is bound to argv, runtime, hosts and lifetime.
func (s *Server) approveContained(ctx context.Context, kind Kind, rr *RunRequest, plan *containedPlan, d *decision, notify func(string)) *refusal {
	if !needsApproval(plan.approval, kind) {
		return nil
	}
	if s.cfg.Approve == nil {
		return &refusal{CodeRefused, exitcode.ApprovalRequired, fmt.Sprintf("runtime %s needs an approval for %s callers and this daemon cannot collect one", runtime.RuntimeContained, kind)}
	}
	req := ApprovalRequest{
		Connection: rr.Connection, Runtime: runtime.RuntimeContained, Argv: rr.Command, Hosts: plan.hosts, TTL: plan.maxRun, Caller: kind,
		Project: plan.project, Notify: notify,
		Plan: fmt.Sprintf("run %s in a sandbox with a placeholder for the %s credential, which the real value replaces only toward its bound hosts\n  project: %s (read-write)\n  network: %s\n  lifetime: %s",
			strings.Join(rr.Command, " "), rr.Connection, plan.project, hostList(plan.hosts), plan.maxRun),
	}
	d.approvalID = "pending"
	id, err := s.cfg.Approve(ctx, req)
	if err != nil {
		return &refusal{CodeRefused, exitcode.ApprovalRequired, "approval refused: " + err.Error()}
	}
	d.approvalID = id
	return nil
}
