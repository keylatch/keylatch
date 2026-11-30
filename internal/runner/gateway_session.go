package runner

import (
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
)

// GatewayAddrPlaceholder stands in for the gateway host:port in a
// SessionEnv until the process that starts the child knows where the gateway
// is reachable from inside its own sandbox.
const GatewayAddrPlaceholder = "{gateway}"

// SessionEnv describes how a gateway-backed child environment differs from the
// caller's: variables to remove, and variables to set.
type SessionEnv struct {
	Strip []string    `json:"strip,omitempty"`
	Set   []EnvAssign `json:"set"`
}

// EnvAssign is one environment variable assignment.
type EnvAssign struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// GatewaySessionEnv returns the child environment changes for a gateway run.
// The provider key variables declared by the template are stripped; the
// gateway URL, the session token and the runtime name are set. addr is the
// gateway's host:port, or GatewayAddrPlaceholder.
//
// When the template declares SDK routes the child also gets the SDK base URL
// and the one key variable that holds the template's auth secret carries the
// session token, because an SDK refuses to start without a key and sends it as
// its credential header, which the gateway swaps for the real one. The session
// token is then in OPENAI_API_KEY and the like as well as
// KEYLATCH_GATEWAY_TOKEN, so a tool that echoes *_API_KEY prints the
// short-lived session token; the child output guard redacts it from stdout and
// stderr. Other declared variables (a webhook or signing secret) are stripped
// and not set. For github the key variable is GITHUB_TOKEN, so gh and git run
// under the gateway runtime would send the session token to github.com; use
// the gateway URL for API clients and the placeholder runtime for git and gh.
func GatewaySessionEnv(tmpl registry.ConnectionTemplate, addr, jwtStr string) SessionEnv {
	env := SessionEnv{}
	for _, rule := range tmpl.InjectionRules {
		env.Strip = append(env.Strip, rule.EnvVar)
	}
	env.Set = append(env.Set, EnvAssign{"KEYLATCH_GATEWAY_URL", "http://" + addr})
	if tmpl.HasSDKRoutes() {
		env.Set = append(env.Set, EnvAssign{sdkBaseURLVar(tmpl), SDKBaseURL(tmpl, addr)})
		for _, name := range sdkKeyEnvVars(tmpl) {
			env.Set = append(env.Set, EnvAssign{name, jwtStr})
		}
	}
	return SessionEnv{
		Strip: env.Strip,
		Set: append(env.Set,
			EnvAssign{"KEYLATCH_GATEWAY_TOKEN", jwtStr},
			EnvAssign{"KEYLATCH_RUNTIME", gatewayMode},
		),
	}
}

// sdkKeyEnvVars returns the environment variables that carry the session token
// for an SDK: only the variable of the secret field the template's auth
// placement sends, which is the field the gateway swaps for the real value (the
// template's first secret field). Any other injection variable, such as a
// webhook signing secret, is stripped and never set to a token. A template that
// declares no secret fields falls back to the source of its first injection rule.
func sdkKeyEnvVars(tmpl registry.ConnectionTemplate) []string {
	var auth string
	switch {
	case len(tmpl.SecretFields) > 0:
		auth = tmpl.SecretFields[0].Name
	case len(tmpl.InjectionRules) > 0:
		auth = tmpl.InjectionRules[0].Source
	}
	var out []string
	for _, rule := range tmpl.InjectionRules {
		if rule.Source == auth {
			out = append(out, rule.EnvVar)
		}
	}
	return out
}

// Apply builds the child environment from base. KEYLATCH_* variables are
// dropped except the ones the session sets; with cleanEnv the base is reduced
// to a minimal set first and extra names survive it.
func (s SessionEnv) Apply(base []string, cleanEnv bool, extra []string) []string {
	strip := make(map[string]struct{}, len(s.Strip))
	for _, name := range s.Strip {
		strip[name] = struct{}{}
	}
	scrubbed := ScrubChildEnv(base)
	kept := make([]string, 0, len(scrubbed))
	for _, e := range scrubbed {
		name := e
		for i := 0; i < len(e); i++ {
			if e[i] == '=' {
				name = e[:i]
				break
			}
		}
		if _, drop := strip[name]; !drop {
			kept = append(kept, e)
		}
	}

	var out []string
	if cleanEnv {
		out = runtime.CleanBaseEnv(kept, extra...)
	} else {
		keep := make([]string, 0, len(s.Set))
		for _, a := range s.Set {
			keep = append(keep, a.Name)
		}
		out = runtime.FilterChildEnv(kept, keep...)
	}
	// Manager auth is dropped even when extra asks to keep it: it opens the whole vault.
	out = runtime.StripManagerAuth(out)
	for _, a := range s.Set {
		out = appendOrReplace(out, a.Name, a.Value)
	}
	return out
}
