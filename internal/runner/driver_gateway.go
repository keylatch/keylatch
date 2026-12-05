package runner

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/canary"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
)

// gatewayMode is the KEYLATCH_RUNTIME value injected into the child env.
const gatewayMode = string(runtime.RuntimeGateway)

// ErrGatewayNotRunning is returned when the gateway driver cannot reach the
// gateway server.
var ErrGatewayNotRunning = errors.New("runner: gateway is not running — run 'keylatch gateway up' first")

// gatewayDriver mints a scoped session token, injects KEYLATCH_GATEWAY_URL and
// KEYLATCH_GATEWAY_TOKEN into the child environment, and execs the subprocess.
// When the template declares SDK routes the child also gets the SDK base URL
// and key variables, so an unmodified SDK reaches the gateway. The provider
// API key is NOT injected into the child environment.
type gatewayDriver struct {
	server         GatewayServerStarter
	signingKey     []byte
	tokenStorePath string
	// settings holds the resolved operating-mode effective settings.
	// A zero-value settings struct disables all optional subsystems.
	settings runtime.EffectiveSettings
	// auditEmitter is optional; when non-nil canary events are emitted via it.
	auditEmitter audit.Emitter
}

// NewGatewayDriver returns a Driver that uses the gateway runtime.
//
// server provides the gateway address (e.g. "127.0.0.1:7878").
// signingKey must be 32 bytes. tokenStorePath is the path for JWT persistence.
func NewGatewayDriver(server GatewayServerStarter, signingKey []byte, tokenStorePath string) Driver {
	return &gatewayDriver{
		server:         server,
		signingKey:     signingKey,
		tokenStorePath: tokenStorePath,
	}
}

// NewGatewayDriverWithSettings returns a gatewayDriver with operating-mode
// effective settings and an optional audit emitter (may be nil).
// Used when operating mode is resolved at run time.
func NewGatewayDriverWithSettings(
	server GatewayServerStarter,
	signingKey []byte,
	tokenStorePath string,
	settings runtime.EffectiveSettings,
	emitter audit.Emitter,
) Driver {
	return &gatewayDriver{
		server:         server,
		signingKey:     signingKey,
		tokenStorePath: tokenStorePath,
		settings:       settings,
		auditEmitter:   emitter,
	}
}

// Run implements Driver for gatewayDriver.
//
// Steps:
//  1. Verify the gateway server is running.
//  2. Mint a scoped session token for the requested capability.
//  3. Build child environment: gateway URL, SDK variables when the template has
//     SDK routes, and the session token. No provider API key.
//  4. Launch subprocess with child env.
//  5. Return RuntimeReceipt.
func (d *gatewayDriver) Run(ctx context.Context, req ExecRequest, tmpl registry.ConnectionTemplate) (RuntimeReceipt, error) {
	receipt := RuntimeReceipt{
		Provider:        req.ConnectionSlug,
		Capability:      req.Capability,
		Runtime:         gatewayMode,
		CredentialShape: string(runtime.DeliveryKeylatchSessionToken),
	}

	if len(req.Command) == 0 {
		receipt.PolicyDecision = "empty_command"
		return receipt, fmt.Errorf("gateway driver: empty command")
	}

	// Step 1: verify gateway is running before any credential operation.
	if !d.server.Running() {
		receipt.PolicyDecision = "gateway_not_running"
		return receipt, ErrGatewayNotRunningStructured(tmpl.Provider, gatewayMode)
	}

	// A run whose events cannot be recorded does not get a token.
	if d.auditEmitter != nil {
		if err := audit.Ready(d.auditEmitter); err != nil {
			receipt.PolicyDecision = "audit_unavailable"
			return receipt, fmt.Errorf("gateway driver: the audit log cannot record this run: %w", err)
		}
	}

	// Step 2: mint a scoped session token.
	actor := req.Actor
	if actor == "" {
		actor = "gateway_driver"
	}
	jwtStr, revoke, err := sessionToken(d.signingKey, d.tokenStorePath, actor, req.Caller, req.Command, sessionCapabilities(tmpl, req.Capability), req.TTL)
	if err != nil {
		receipt.PolicyDecision = "token_mint_failed"
		return receipt, fmt.Errorf("gateway driver: mint token: %w", err)
	}
	defer revoke()

	// Step 3: build child env. Strip provider keys declared in
	// InjectionRules, then inject the gateway URL and the session token.
	// The provider API key must not reach the subprocess.
	childEnv := GatewaySessionEnv(tmpl, d.server.Addr(), jwtStr).Apply(os.Environ(), req.CleanEnv, req.ExtraEnvVars)
	childEnv = mergeEnvPairs(childEnv, req.LocalEnv)

	// Canary injection — when enabled, mint a canary token and inject it
	// into the child env. The token value is never logged; only metadata is emitted.
	secrets := [][]byte{[]byte(jwtStr)}
	if d.settings.CanaryInjectionEnabled {
		canaryToken, canaryErr := canary.BuildCanary(tmpl.Provider)
		if canaryErr == nil {
			secrets = append(secrets, []byte(canaryToken))
			envVar := canary.EnvVarName(tmpl.Provider)
			childEnv = appendOrReplace(childEnv, envVar, canaryToken)
			// Emit audit event with metadata only — no token value.
			if d.auditEmitter != nil {
				if err := d.auditEmitter.Emit(ctx, audit.Event{
					Action:  audit.ActionCanaryInjected,
					Outcome: audit.OutcomeOK,
					Extra: map[string]any{
						"provider": tmpl.Provider,
						// Use HMAC'd form — never log raw actor IDs.
						"session_id_hmac": fmt.Sprintf("%x", sha256.Sum256([]byte(actor)))[:16],
					},
				}); err != nil {
					// The decoy would go out unrecorded, so nothing is launched.
					receipt.PolicyDecision = "audit_unavailable"
					return receipt, fmt.Errorf("gateway driver: the audit log cannot record the canary: %w", err)
				}
			}
		}
	}

	// Step 4: launch subprocess.
	stdout := req.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := req.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	//nolint:gosec // G204: command allowlist enforcement is caller-side (DispatchRunner.Run).
	cmd := exec.CommandContext(ctx, req.Command[0], req.Command[1:]...)
	cmd.Env = childEnv
	guard := newOutputGuard(stdout, stderr, req.WorkingDir, req.FileScan, secrets...)
	cmd.Stdout = guard.Stdout()
	cmd.Stderr = guard.Stderr()
	if req.Stdin != nil {
		cmd.Stdin = req.Stdin
	} else {
		cmd.Stdin = os.Stdin
	}
	if req.WorkingDir != "" {
		cmd.Dir = req.WorkingDir
	}

	start := time.Now()
	runErr := cmd.Run()
	receipt.TTL = time.Since(start) // stores actual execution duration (not a cap)
	receipt.LeakedFiles = guard.Finish()

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			receipt.ExitCode = exitErr.ExitCode()
			return receipt, nil
		}
		receipt.PolicyDecision = "process_error"
		return receipt, fmt.Errorf("gateway driver: subprocess: %w", runErr)
	}

	receipt.PolicyDecision = "allowed"
	return receipt, nil
}

// SDKBaseURL is the base URL an SDK is pointed at: the provider's mount point
// on the gateway, ending where the SDK's own request paths begin. The openai
// SDK appends "/chat/completions" to its base URL, so its base ends in /v1;
// the anthropic SDK appends "/v1/messages", so its base does not.
func SDKBaseURL(tmpl registry.ConnectionTemplate, addr string) string {
	base := "http://" + addr + "/sdk/" + tmpl.Provider
	switch {
	case tmpl.Custom != nil, tmpl.Provider == "openai":
		base += "/v1"
	case tmpl.Provider == "openrouter":
		base += "/api/v1"
	}
	return base
}

// sdkBaseURLVar returns the environment variable the provider's SDK reads for
// its base URL, and whether that redirect is known to work. Only a custom
// connection's own base URL variable and the SDKs the gateway's end-to-end
// tests drive (openai, anthropic, openrouter) count. For any other provider no
// variable is named, because a client such as gh, git or a vendor CLI that
// reads the key variable would send the session token to the real host.
func sdkBaseURLVar(tmpl registry.ConnectionTemplate) (string, bool) {
	if tmpl.Custom != nil && tmpl.Custom.BaseURLEnv != "" {
		return tmpl.Custom.BaseURLEnv, true
	}
	switch tmpl.Provider {
	case "openai":
		return "OPENAI_BASE_URL", true
	case "anthropic":
		return "ANTHROPIC_BASE_URL", true
	case "openrouter":
		return "OPENROUTER_BASE_URL", true
	}
	return "", false
}

// appendOrReplace sets key=value in env, replacing an existing entry if present.
func appendOrReplace(env []string, key, value string) []string {
	prefix := envNameKey(key) + "="
	for i, e := range env {
		if len(e) >= len(prefix) && envNameKey(e[:len(prefix)]) == prefix {
			env[i] = key + "=" + value
			return env
		}
	}
	return append(env, key+"="+value)
}
