package control

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/harness"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/runtime"
)

// needsApproval says whether a run must be approved before it starts. The
// policy's answer decides; a policy that gave none leaves constrained callers
// needing one.
func needsApproval(approval string, kind Kind) bool {
	switch approval {
	case connpolicy.ApprovalAsk, connpolicy.ApprovalPresence:
		return true
	case connpolicy.ApprovalAuto:
		return false
	}
	return kind.Constrained()
}

// gateRuntime asks the policy engine whether the caller may use the runtime for
// this request. A daemon without an engine serves gateway and placeholder
// sessions as before and refuses anything that must be decided (required).
func (s *Server) gateRuntime(ctx context.Context, kind Kind, rr *RunRequest, mode runtime.RuntimeMode, required bool) (enforce.Decision, *refusal) {
	if s.cfg.Decide == nil {
		if required {
			return enforce.Decision{}, &refusal{CodeRefused, exitcode.PolicyDeny, fmt.Sprintf("runtime %s needs a policy engine and this daemon has none", mode)}
		}
		return enforce.Decision{Allow: true}, nil
	}
	dec := s.cfg.Decide(ctx, enforce.Request{
		Connection: rr.Connection, Runtime: string(mode), Caller: kind,
		Command: rr.Command, CWD: rr.CWD,
	})
	if !dec.Allow {
		return dec, &refusal{CodeRefused, exitcode.PolicyDeny, fmt.Sprintf("policy denies %s: %s%s", mode, dec.Reason, denialHint(dec, kind, rr.Connection, mode))}
	}
	return dec, nil
}

// denialHint names the command that lifts a denial of the caller kind or its
// runtime: allowing a host caller is a deliberate step the user takes, and for an
// agent the way to see what its document says is policy check.
func denialHint(dec enforce.Decision, kind Kind, connection string, mode runtime.RuntimeMode) string {
	if dec.Cause == "" {
		return ""
	}
	switch kind {
	case KindHost:
		return fmt.Sprintf("; to allow host callers run `keylatch policy allow %s --as host --runtime %s`", connection, mode)
	case KindAgent:
		return fmt.Sprintf("; to see what the policy allows an agent run `keylatch policy check %s --as agent`", connection)
	}
	return ""
}

// approveSession collects the approval a gateway, placeholder or adapter request needs.
// The prompt names hosts, the hosts the session's credential is actually sent
// to, and the policy's TTL, which also bounds the session.
func (s *Server) approveSession(ctx context.Context, kind Kind, rr *RunRequest, mode runtime.RuntimeMode, dec enforce.Decision, hosts []string) *refusal {
	if s.cfg.Approve == nil {
		return &refusal{CodeRefused, exitcode.ApprovalRequired, fmt.Sprintf("runtime %s needs an approval for %s callers and this daemon cannot collect one", mode, kind)}
	}
	req := ApprovalRequest{
		Connection: rr.Connection, Runtime: mode, Argv: rr.Command, Hosts: hosts, TTL: dec.MaxTTL, Caller: kind, Project: rr.CWD,
		Plan: fmt.Sprintf("run %s with %s access to %s", strings.Join(rr.Command, " "), mode, rr.Connection),
	}
	if _, err := s.cfg.Approve(ctx, req); err != nil {
		return &refusal{CodeRefused, exitcode.ApprovalRequired, "approval refused: " + err.Error()}
	}
	return nil
}

// pathVars are the values of the ${variables} a policy's paths may use for a
// run in project.
func (s *Server) pathVars(project string) map[string][]string {
	home := s.homeDir()
	vars := map[string][]string{
		"project":        {project},
		"keylatch_state": {paths.ConfigDir(s.cfg.Env)},
	}
	if home != "" {
		vars["~"] = []string{home}
	}
	if cc := s.cfg.Contained; cc != nil {
		vars["toolchain_caches"] = cc.ReadOnly
	}
	if home != "" {
		for _, p := range []string{".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware"} {
			vars["browser_profiles"] = append(vars["browser_profiles"], filepath.Join(home, p))
		}
		for _, p := range harness.ConfigDirNames() {
			vars["harness_config"] = append(vars["harness_config"], filepath.Join(home, p))
		}
	}
	return vars
}

// expandPaths turns a policy's paths into absolute ones: ${name} becomes each
// of its values, ~/ the home directory in vars. A path that cannot be expanded,
// ~ with no home among them included, is dropped.
func expandPaths(list []string, vars map[string][]string) []string {
	home := ""
	if h := vars["~"]; len(h) > 0 {
		home = h[0]
	}
	var out []string
	for _, p := range list {
		switch {
		case strings.HasPrefix(p, "${"):
			name, rest, ok := strings.Cut(strings.TrimPrefix(p, "${"), "}")
			if !ok {
				continue
			}
			for _, v := range vars[name] {
				out = append(out, filepath.Join(v, rest))
			}
		case p == "~" || strings.HasPrefix(p, "~/"):
			if home != "" {
				out = append(out, filepath.Join(home, strings.TrimPrefix(p, "~")))
			}
		case filepath.IsAbs(p):
			out = append(out, filepath.Clean(p))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
