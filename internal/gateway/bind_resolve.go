package gateway

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/keylatch/keylatch/internal/llmcontext"
)

// EnvListenKey is the environment variable that permits the gateway server to
// bind to a non-loopback address (e.g. for reachability from a Docker
// container's host network). It is a Docker-oriented alternative to
// --unsafe-bind-all: functionally equivalent (both ultimately require
// ServerOptions.AllowExternalBind=true and both are still subject to New's
// LLM-session fail-closed check), but the configured listen address and
// EnvListenKey let the operator specify the exact advertised address instead
// of always binding 0.0.0.0.
const EnvListenKey = "KEYLATCH_GATEWAY_LISTEN"

// EnvAllowSourceKey holds the CIDRs callers must come from, comma-separated,
// for a gateway that has no allow_source in the operator config (a container
// configured through its environment).
const EnvAllowSourceKey = "KEYLATCH_GATEWAY_ALLOW_SOURCE"

// AllowSourcesFromEnv returns the CIDRs listed in EnvAllowSourceKey.
func AllowSourcesFromEnv(env llmcontext.Lookup) []string {
	var out []string
	for _, v := range strings.Split(env(EnvAllowSourceKey), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ResolveBindAddr computes the gateway server's bind address and whether a
// non-loopback bind should be explicitly permitted (ServerOptions.AllowExternalBind).
//
// Precedence (highest first):
//  1. configured (gateway.service.listen in the operator config)
//  2. KEYLATCH_GATEWAY_LISTEN env var
//  3. existing behaviour: --unsafe-bind-all -> "0.0.0.0:<port>", else "127.0.0.1:<port>"
//
// Callers MUST still pass the result through New(), which enforces the
// fail-closed rule: any non-loopback bind is rejected outright when
// llmcontext.IsLLMSession is true, regardless of what this function returns.
func ResolveBindAddr(port int, configured string, unsafeBindAll bool, env llmcontext.Lookup) (bind string, allowExternal bool) {
	bind = fmt.Sprintf("127.0.0.1:%d", port)
	if unsafeBindAll {
		bind = "0.0.0.0:" + strconv.Itoa(port)
		allowExternal = true
	}

	if configured != "" {
		return configured, true
	}
	if env != nil {
		if v := env(EnvListenKey); v != "" {
			return v, true
		}
	}
	return bind, allowExternal
}
