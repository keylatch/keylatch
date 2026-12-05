package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/daemon"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// health_cmd.go — value-free readiness check for container HEALTHCHECK use.
//
// A distroless image has no shell, so a Dockerfile HEALTHCHECK must invoke
// the keylatch binary itself rather than a shell one-liner:
//
//	HEALTHCHECK CMD ["/keylatch", "health"]
//
// The command name must stay exactly "health": the container images'
// HEALTHCHECK instruction and the Docker guide both name it.
//
// docker HEALTHCHECK exit code contract: 0 = healthy, 1 = unhealthy, 2 =
// reserved by Docker. This command therefore uses the literal exit codes 0/1
// rather than internal/exitcode's constants (which encode unrelated CLI
// semantics, e.g. exitcode.SecurityBlock == 2, which would collide with
// Docker's reserved code).
//
// Healthy means all of: the config and the keyring exist and are readable,
// and the gateway answers GET /health with a 2xx status at its configured
// listen address (the operator config, else KEYLATCH_GATEWAY_LISTEN, else
// 127.0.0.1:7878). A container that has not been set up yet is unhealthy.
//
// It is a pure readiness probe: it sends no token, reads no secret and
// prints no credential value, only paths' readability and the listen address.

// healthProbeTimeout is shorter than the container health check timeout (5 s
// in the images and the compose recipes), so a hung gateway reads as
// unhealthy instead of as a timed-out check.
const healthProbeTimeout = 3 * time.Second

// healthExit ends the process with the check's status; tests replace it.
var healthExit = os.Exit

// defaultGatewayPort is the port `gateway up` listens on without a configured
// listen address.
const defaultGatewayPort = 7878

// healthCheckResult is the pure, testable result of a health check — no I/O
// side effects (no os.Exit), so it can be exercised directly by unit tests
// without terminating the test process.
type healthCheckResult struct {
	Healthy bool
	Lines   []string
}

// gatewayProbe returns the HTTP status of a GET to url.
type gatewayProbe func(url string) (int, error)

func httpGatewayProbe(url string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), healthProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// gatewayHealthURL is where the gateway configured for env answers /health. A
// wildcard listen address is reached through loopback.
func gatewayHealthURL(env llmcontext.Lookup, cfgPath string) string {
	var configured string
	if cfg, err := config.Load(cfgPath); err == nil {
		configured = settingsFromConfig(cfg).Listen
	}
	bind, _ := gateway.ResolveBindAddr(defaultGatewayPort, configured, false, env)
	host, port, err := net.SplitHostPort(bind)
	if err != nil {
		return "http://" + bind + "/health"
	}
	if ip, perr := netip.ParseAddr(host); host == "" || (perr == nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if perr == nil && ip.Is6() {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, port) + "/health"
}

// checkHealth runs the readiness checks and returns a pure result. daemonUp
// and probe are injected for testability; production callers pass
// daemon.IsRunning and httpGatewayProbe.
func checkHealth(env llmcontext.Lookup, probeServer bool, daemonUp func() bool, probe gatewayProbe) healthCheckResult {
	res := healthCheckResult{Healthy: true}
	fail := func(line string) {
		res.Healthy = false
		res.Lines = append(res.Lines, line)
	}

	cfgPath := paths.Config(env)
	if _, err := os.Stat(cfgPath); err != nil {
		if os.IsNotExist(err) {
			fail("config: not present (not set up)")
		} else {
			fail("config: NOT READABLE")
		}
	} else {
		res.Lines = append(res.Lines, "config: ok")
	}

	if _, err := os.Stat(paths.KeyringPath(env)); err != nil {
		if os.IsNotExist(err) {
			fail("keyring: not present (not set up)")
		} else {
			fail("keyring: NOT READABLE")
		}
	} else {
		res.Lines = append(res.Lines, "keyring: ok")
	}

	if probe != nil {
		url := gatewayHealthURL(env, cfgPath)
		status, err := probe(url)
		switch {
		case err != nil:
			fail("gateway: not answering at " + strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/health"))
		case status < 200 || status > 299:
			fail(fmt.Sprintf("gateway: answered %d at %s", status, strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/health")))
		default:
			res.Lines = append(res.Lines, "gateway: serving")
		}
	}

	if probeServer {
		// Informational only: a local keylatchd server is optional.
		if daemonUp != nil && daemonUp() {
			res.Lines = append(res.Lines, "server: reachable")
		} else {
			res.Lines = append(res.Lines, "server: not reachable (informational)")
		}
	}

	if res.Healthy {
		res.Lines = append(res.Lines, "healthy")
	} else {
		res.Lines = append(res.Lines, "unhealthy")
	}
	return res
}

func newHealthCmd() *cobra.Command {
	var probeServer bool

	cmd := &cobra.Command{
		Use:    "health",
		Short:  "Check local readiness (safe for container HEALTHCHECK)",
		Hidden: true, // operational plumbing, not a daily-use command
		Long: `Prints a short readiness summary and exits 0 when keylatch is ready, or 1
otherwise. Never reads or prints credential values and sends no token.

Ready means:
  - the config file and the keyring exist and are readable (a container that
    has not been set up is not ready)
  - the gateway answers GET /health with a 2xx status at its configured
    listen address (the operator config, else KEYLATCH_GATEWAY_LISTEN, else
    127.0.0.1:7878), within 3 seconds
  - --probe-server: best-effort check that a local keylatchd server responds;
    informational, it never fails the check on its own

Safe to use as a distroless container HEALTHCHECK, which has no shell and
must invoke the binary directly:

  HEALTHCHECK CMD ["/keylatch", "health"]`,
		RunE: func(c *cobra.Command, _ []string) error {
			res := checkHealth(llmcontext.DefaultLookup, probeServer, daemon.IsRunning, httpGatewayProbe)
			out := c.OutOrStdout()
			for _, l := range res.Lines {
				fmt.Fprintln(out, l)
			}
			if !res.Healthy {
				healthExit(1)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&probeServer, "probe-server", false,
		"also probe a local keylatchd server (best-effort; never fails the healthcheck on its own)")
	return cmd
}
