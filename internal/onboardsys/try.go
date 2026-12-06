package onboardsys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/onboarding"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
	"github.com/keylatch/keylatch/internal/policy/enforce"
	"github.com/keylatch/keylatch/internal/registry"
	"github.com/keylatch/keylatch/internal/runtime"
)

const (
	// tryTimeout bounds the test request, with room for the request's own 30
	// second limit.
	tryTimeout = 35 * time.Second
	// tryOutputLimit bounds what is read of the request's output.
	tryOutputLimit = 64 << 10
	// tryWaitDelay is how long the request's output may stay open after it ends.
	tryWaitDelay = 3 * time.Second
)

// TryResult is what the person sees of the test request: whether it worked, the
// status code and how long it took. The provider's answer is not part of it.
type TryResult struct {
	OK   bool          `json:"ok"`
	HTTP int           `json:"http,omitempty"`
	Took time.Duration `json:"took"`
}

// MintedProvider reports a provider whose runs hold only placeholders, so there
// is no generic request to send.
func MintedProvider(id string) bool {
	t, err := registry.Get(id)
	return err == nil && len(t.MintedFields) > 0 && t.RuntimeSupport.Preferred == "placeholder"
}

// TryCommand returns the arguments of `keylatch` that send one request through
// keylatch for the connection, and whether keylatch can run it for you. The
// answer is written to the null device and only the status code is printed.
func TryCommand(conn string, lookup llmcontext.Lookup) (argv []string, runnable bool) {
	base := []string{"run", conn, "--"}
	if MintedProvider(conn) {
		return append(base, "<provider command>"), false
	}
	var endpoint string
	if t, err := registry.Get(conn); err == nil && t.Custom == nil {
		endpoint = t.TestStrategy.Endpoint
	} else if customs, err := customsecret.Load(paths.CustomSecrets(lookup)); err == nil {
		for _, c := range customs {
			if c.Name == conn && len(c.Hosts) > 0 && !strings.ContainsAny(c.Hosts[0], "*/") {
				endpoint = "https://" + c.Hosts[0] + "/"
			}
		}
	}
	if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		return append(base, "<provider command>"), false
	}
	return append(base, "curl", "-sS", "--fail", "--max-time", "30", "-o", os.DevNull, "-w", "%{http_code}", endpoint), true
}

// hostRuntime is the runtime mode a request of the connection from the person's
// own command asks the policy for: the one `run` selects, which is the
// placeholder runtime only where the system broker serves it.
func (s *System) hostRuntime(conn string) string {
	t, err := registry.Get(conn)
	if err != nil {
		return connpolicy.RuntimeGateway
	}
	served := runtime.Served{}
	if s.BrokerInstalled() {
		served = runtime.Served{Placeholder: true, Adapter: true}
	}
	return string(runtime.Select(t, served))
}

var statusCode = regexp.MustCompile(`\b[1-5][0-9]{2}\s*$`)

// Try sends one request for the connection through keylatch, as the person's own
// command would, and reports its status. It never grants access: a connection
// whose policy refuses commands the person runs themselves, or a provider with
// no generic request, ends with the command to run in a terminal.
func (s *System) Try(ctx context.Context, conn string) (TryResult, error) {
	look := s.lookup()
	argv, runnable := TryCommand(conn, look)
	if !runnable {
		return TryResult{}, onboarding.ErrTryNotRunnable
	}
	decision := s.decide(ctx, conn, s.hostRuntime(conn))
	if !decision.Allow || decision.ApprovalRequired {
		return TryResult{}, onboarding.ErrTryPolicy
	}
	if s.CLIPath == nil {
		return TryResult{}, onboarding.ErrTryFailed.With(errors.New("no keylatch program is bundled with this app"))
	}
	exe, err := s.CLIPath()
	if err != nil {
		return TryResult{}, onboarding.ErrTryFailed.With(err)
	}
	if !s.tryMu.TryLock() {
		return TryResult{}, onboarding.ErrTryBusy
	}
	defer s.tryMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	var out bytes.Buffer
	start := time.Now()
	err = s.runCLI(ctx, exe, argv, &limitWriter{w: &out, left: tryOutputLimit})
	res := TryResult{Took: time.Since(start).Round(time.Millisecond)}
	if m := statusCode.FindString(out.String()); m != "" {
		res.HTTP, _ = strconv.Atoi(strings.TrimSpace(m))
	}
	if err != nil {
		return res, onboarding.ErrTryFailed.With(fmt.Errorf("the test request failed: %w", err))
	}
	res.OK = true
	return res, nil
}

func defaultDecide(ctx context.Context, conn, mode string) enforce.Decision {
	return enforce.Decide(ctx, enforce.Request{Connection: conn, Action: enforce.DefaultAction, Runtime: mode, Caller: callerkind.Local(llmcontext.DefaultLookup, false).Kind})
}

func defaultRunCLI(ctx context.Context, exe string, args []string, out *limitWriter) error {
	cmd := exec.CommandContext(ctx, exe, args...) //nolint:gosec // the bundled keylatch program and a fixed request
	cmd.Stdout = out
	// A grandchild that keeps the output pipe open must not hold Wait forever.
	cmd.WaitDelay = tryWaitDelay
	return cmd.Run()
}

// limitWriter keeps the first left bytes and drops the rest, without failing the
// writer, so a command that prints more is not stopped by a short write.
type limitWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if l.left > 0 {
		keep := min(n, l.left)
		l.w.Write(p[:keep])
		l.left -= keep
	}
	return n, nil
}
