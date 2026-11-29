package gatewayctl

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// Process launches and ends the gateway process.
type Process interface {
	// Launch starts the gateway with output appended to logPath; exited reports an early exit and abort kills a stalled start.
	Launch(ctx context.Context, logPath string) (exited <-chan error, abort func(), err error)
	// Terminate asks the gateway recorded in the PID file to exit.
	Terminate(pidPath string) error
}

// childEnvKeys are the settings the gateway child must see as the service does, since a lookup cannot be enumerated.
var childEnvKeys = []string{
	"XDG_CONFIG_HOME", "KEYLATCH_BACKEND", "KEYLATCH_CONFIG_DIR", "KEYLATCH_CONFIG", "KEYLATCH_VAULT_PATH",
	"KEYLATCH_AUDIT_PATH", "KEYLATCH_AUDIT_SALT_PATH", "KEYLATCH_AUDIT_KEY_PATH", "KEYLATCH_POLICY_PATH",
	"KEYLATCH_GRANTS_PATH", "KEYLATCH_GRANTS_DIR", "KEYLATCH_GRANT_ACCESSOR_KEY_PATH", "KEYLATCH_ACTORS_PATH",
	"KEYLATCH_PROJECTS_PATH", "KEYLATCH_CUSTOM_SECRETS_PATH", "KEYLATCH_KEYRING_DIR", "KEYLATCH_KEYRING_PATH",
	"KEYLATCH_KEYRING_IDENTITY_PATH", "KEYLATCH_GATEWAY_DIR", "KEYLATCH_GATEWAY_CONFIG", "KEYLATCH_GATEWAY_SIGNING_KEY",
	"KEYLATCH_GATEWAY_PID", "KEYLATCH_GATEWAY_LOG", "KEYLATCH_GATEWAY_TOKENS", "KEYLATCH_GATEWAY_LISTEN",
	"KEYLATCH_APPROVALS_DIR", "KEYLATCH_SESSIONS_PATH", "KEYLATCH_RECEIPTS_PATH", "KEYLATCH_DAEMON_STATE_PATH",
}

// execProcess runs `gateway up` from an executable that serves it: keylatch, or keylatchd.
type execProcess struct {
	exe string
	env llmcontext.Lookup
}

func (p execProcess) Launch(_ context.Context, logPath string) (<-chan error, func(), error) {
	exe := p.exe
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return nil, nil, err
		}
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(exe, "gateway", "up") //nolint:gosec // exe is this binary; the arguments are fixed
	cmd.Env = p.childEnv()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	detach(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, nil, fmt.Errorf("start the gateway: %w", err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
		_ = logFile.Close()
	}()
	return exited, func() { _ = cmd.Process.Kill() }, nil
}

// childEnv is the process environment with the service's own settings applied on top.
func (p execProcess) childEnv() []string {
	env := os.Environ()
	if p.env == nil {
		return env
	}
	for _, k := range childEnvKeys {
		if v := p.env(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (execProcess) Terminate(pidPath string) error { return gateway.SendTerm(pidPath) }
