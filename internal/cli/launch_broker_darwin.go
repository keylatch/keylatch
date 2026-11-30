//go:build darwin

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// launchThroughBroker registers a new agent session with the broker, then
// starts the harness as a child of this launcher. The broker reads this
// process's audit token (pid and PID version) at registration and pins it, so
// it classifies a peer as an agent when its parent chain, checked by pid, start
// time and PID version at every step, reaches the launcher. A process that
// loses its lineage, such as a double-forked child reparented to launchd, is
// an agent too. The ticket the broker signs rides in the environment as a
// further signal. The harness's process group is stopped when it exits.
func launchThroughBroker(c *cobra.Command, env llmcontext.Lookup, args []string) error {
	return runInBrokerSession(c.Context(), env, args, c.InOrStdin(), c.OutOrStdout(), c.ErrOrStderr())
}

// runInBrokerSession is launchThroughBroker without the command: the harness
// runs with the given context and standard streams.
func runInBrokerSession(ctx context.Context, env llmcontext.Lookup, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	bc, err := brokerClient(env)
	if err != nil {
		return err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return NewInternalError("launch: %v", err)
	}
	id := hex.EncodeToString(raw[:])
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpSessionRegister, Session: &brokerapi.SessionRequest{ID: id}})
	if err != nil {
		return withExitCodeOperation("launch", err)
	}
	if !resp.OK {
		return brokerFailure("launch", resp)
	}
	defer func() {
		_, _ = bc.Call(brokerapi.Request{Op: brokerapi.OpSessionEnd, Session: &brokerapi.SessionRequest{ID: id}})
	}()
	if resp.Session == nil {
		return NewInternalError("launch: the broker registered the session without a ticket")
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	child := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // G204: the harness is the command the user asked to launch
	child.Env = launchEnvironment(os.Environ(), resp.Session.Ticket)
	child.Stdin = stdin
	child.Stdout = stdout
	child.Stderr = stderr
	return launchCommandError(superviseLaunch(child))
}
