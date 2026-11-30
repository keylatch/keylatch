// Package cli — proxy lifecycle subcommands.
package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// proxyPIDPath returns the proxy PID file path.
func proxyPIDPath(env llmcontext.Lookup) string {
	return proxyPIDPathFromDir(paths.ConfigDir(env))
}

func proxyPIDPathFromDir(dir string) string {
	return dir + "/proxy.pid"
}

// proxyStatePath returns the proxy state file path (stores port alongside PID).
func proxyStatePath(env llmcontext.Lookup) string {
	return proxyStatePathFromDir(paths.ConfigDir(env))
}

func proxyStatePathFromDir(dir string) string {
	return dir + "/proxy.state"
}

// proxyState is the sidecar state written alongside proxy.pid.
// It stores the port so that `proxy status` and `gateway up --with-proxy`
// can determine whether the running proxy is on the expected port.
type proxyState struct {
	PID  int `json:"pid"`
	Port int `json:"port"`
}

// writeProxyState writes the proxy state file atomically.
func writeProxyState(statePath string, st proxyState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("proxy: marshal state: %w", err)
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("proxy: write state tmp: %w", err)
	}
	if err := os.Rename(tmp, statePath); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("proxy: rename state file: %w", err)
	}
	return nil
}

// readProxyState reads the proxy state file. Returns zero-value and nil if the file
// does not exist.
func readProxyState(statePath string) (proxyState, error) {
	data, err := os.ReadFile(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return proxyState{}, nil
		}
		return proxyState{}, fmt.Errorf("proxy: read state %q: %w", statePath, err)
	}
	var st proxyState
	if err := json.Unmarshal(data, &st); err != nil {
		return proxyState{}, fmt.Errorf("proxy: parse state %q: %w", statePath, err)
	}
	return st, nil
}

// removeProxyState removes the proxy state file, ignoring not-found errors.
func removeProxyState(statePath string) error {
	err := os.Remove(statePath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("proxy: remove state %q: %w", statePath, err)
	}
	return nil
}

// proxyLiveness reports whether the proxy daemon is running, based on ~/.keylatch/proxy.pid.
func proxyLiveness(env llmcontext.Lookup) (running bool, pid int, err error) {
	pidPath := proxyPIDPath(env)
	p, running := gateway.IsRunning(pidPath)
	return running, p, nil
}

// newProxyCmdFull returns the fully-implemented `proxy` subcommand.
func newProxyCmdFull() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Manage the keylatch CONNECT proxy",
		Long: `Manage the keylatch CONNECT proxy listener.

The placeholder runtime serves tools that only honour HTTPS_PROXY (git, gh,
npm, pip, cargo, docker) from keylatchd: the child holds placeholders and the
proxy swaps in the real value toward the connection's own hosts. The listener
'gateway up --proxy-listen' is the network form of the same runtime.

Use 'keylatch proxy down' to stop a running proxy and 'keylatch proxy status'
to check its state.

Note: 'keylatch gateway down' does NOT auto-stop the proxy; proxy and gateway
have independent lifecycles. Stop the proxy explicitly with 'keylatch proxy down'.`,
	}

	cmd.AddCommand(newProxyDownCmd())
	cmd.AddCommand(newProxyStatusCmd())
	cmd.AddCommand(newProxyCACmd())
	cmd.AddCommand(newProxyTokenCmd())
	return cmd
}

// newProxyDownCmd returns the `proxy down` subcommand.
func newProxyDownCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "down",
		Short: "Stop the running CONNECT proxy",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			pidPath := proxyPIDPath(env)
			statePath := proxyStatePath(env)

			storedPID, err := gateway.ReadPID(pidPath)
			if err != nil {
				return fmt.Errorf("proxy down: read PID: %w", err)
			}
			if storedPID == 0 {
				fmt.Fprintln(c.OutOrStdout(), "Proxy is not running.")
				return nil
			}

			// Check liveness.
			_, running := gateway.IsRunning(pidPath)
			if !running {
				// Emit audit event for already-dead stale PID path.
				if em := audit.EmitterFromCtx(c.Context()); em != nil {
					_ = em.Emit(c.Context(), audit.Event{
						Action:  "proxy.stopped",
						Outcome: audit.OutcomeOK,
						Extra: map[string]any{
							"pid":    storedPID,
							"reason": "already-dead",
						},
					})
				}
				fmt.Fprintln(c.OutOrStdout(), "Cleaned up stale PID file.")
				_ = removeProxyState(statePath)
				return gateway.RemovePID(pidPath)
			}

			proc, err := os.FindProcess(storedPID)
			if err != nil {
				_ = gateway.RemovePID(pidPath)
				return nil
			}

			// Send SIGTERM.
			reason := "sigterm"
			if err := proc.Signal(syscall.SIGTERM); err != nil {
				_ = gateway.RemovePID(pidPath)
				return nil
			}

			// Wait up to 5 s for graceful exit.
			done := make(chan struct{})
			go func() {
				proc.Wait() //nolint:errcheck
				close(done)
			}()

			select {
			case <-done:
				// Graceful exit.
			case <-time.After(5 * time.Second):
				// Force kill.
				reason = "sigkill"
				_ = proc.Signal(syscall.SIGKILL)
			}

			_ = gateway.RemovePID(pidPath)
			_ = removeProxyState(statePath)

			// Emit audit event.
			if em := audit.EmitterFromCtx(c.Context()); em != nil {
				_ = em.Emit(c.Context(), audit.Event{
					Action:  "proxy.stopped",
					Outcome: audit.OutcomeOK,
					Extra: map[string]any{
						"pid":    storedPID,
						"reason": reason,
					},
				})
			}

			fmt.Fprintf(c.OutOrStdout(), "proxy: stopped (pid: %d, reason: %s)\n", storedPID, reason)
			return nil
		},
	}
}

// proxyStatusOutput is the JSON shape for `proxy status --json`.
type proxyStatusOutput struct {
	Running       bool   `json:"running"`
	PID           *int   `json:"pid"`
	Address       string `json:"address,omitempty"`
	UptimeSeconds *int64 `json:"uptimeSeconds"`
}

// newProxyStatusCmd returns the `proxy status` subcommand.
func newProxyStatusCmd() *cobra.Command {
	var useJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show proxy running state",
		RunE: func(c *cobra.Command, _ []string) error {
			env := llmcontext.DefaultLookup
			pidPath := proxyPIDPath(env)
			statePath := proxyStatePath(env)

			pid, running := gateway.IsRunning(pidPath)

			var uptimeSeconds *int64
			if running {
				info, err := os.Stat(pidPath)
				if err == nil {
					secs := int64(time.Since(info.ModTime()).Seconds())
					uptimeSeconds = &secs
				}
			}

			var pidPtr *int
			if running {
				pidPtr = &pid
			}

			// Read port from state file; fall back to default 8888.
			port := 8888
			if st, err := readProxyState(statePath); err == nil && st.Port != 0 {
				port = st.Port
			}
			addr := fmt.Sprintf("127.0.0.1:%d", port)

			out := proxyStatusOutput{
				Running:       running,
				PID:           pidPtr,
				UptimeSeconds: uptimeSeconds,
			}
			if running {
				out.Address = addr
			}

			if useJSON {
				b, _ := json.MarshalIndent(out, "", "  ")
				fmt.Fprintln(c.OutOrStdout(), string(b))
				return nil
			}

			state := "stopped"
			if running {
				state = "running"
			}
			pidStr := "n/a"
			if pidPtr != nil {
				pidStr = fmt.Sprintf("%d", *pidPtr)
			}
			fmt.Fprintf(c.OutOrStdout(), "proxy: %s (pid: %s)\n", state, pidStr)
			if running && uptimeSeconds != nil {
				fmt.Fprintf(c.OutOrStdout(), "proxy: address: %s, uptime: %ds\n", addr, *uptimeSeconds)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&useJSON, "json", false, "output as JSON")
	return cmd
}
