package contained

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/winpipe"
)

// replayed is a pipe connection wrapped the way the broker wraps the one it
// replays the first bytes of.
type replayed struct {
	*winpipe.Conn
	r io.Reader
}

var _ pipeCaller = replayed{}

func TestRemoteNeedsTheUsersPipeAndNoTerminal(t *testing.T) {
	spec := Spec{Argv: []string{"x"}, Project: `C:\p`, EgressDir: `C:\e`, RootDir: `C:\r`}
	_, err := (&Remote{}).Start(spec)
	assert.ErrorContains(t, err, "connection of the user")
	spec.TTY = &Winsize{}
	_, err = (&Remote{}).Start(spec)
	assert.ErrorContains(t, err, "terminal")
}

// TestRemoteAsksTheHelperAndRelaysItsEvents plays the helper: it sees the
// request the broker sends and answers it.
func TestRemoteAsksTheHelperAndRelaysItsEvents(t *testing.T) {
	server, _ := connectedPipe(t)
	caller := replayed{Conn: server, r: strings.NewReader("")}
	self, err := server.ClientSID()
	require.NoError(t, err)

	brokerEnd, helperEnd := net.Pipe()
	seen := make(chan sandboxRequest, 1)
	go func() {
		defer func() { _ = helperEnd.Close() }()
		r := newSandboxReader(helperEnd)
		var req sandboxRequest
		if readSandboxFrame(r, &req) != nil {
			return
		}
		seen <- req
		_ = writeSandboxFrame(helperEnd, sandboxEvent{Started: true})
		var ctl sandboxControl
		if readSandboxFrame(r, &ctl) != nil {
			return
		}
		code := 128 + ctl.Signal
		_ = writeSandboxFrame(helperEnd, sandboxEvent{Exit: &code})
	}()

	l, err := (&Remote{}).ListenProxy()
	require.NoError(t, err)
	root, project, egress := t.TempDir(), t.TempDir(), t.TempDir()
	spec := Spec{
		Argv: []string{"tool", "arg"}, Env: []string{"KEY=placeholder", "HOME=/home/keylatch/x"}, Project: project, EgressDir: egress, RootDir: root,
		ProxyListener: l, ProxyPort: l.Addr().(*net.TCPAddr).Port, ProxyToken: "pw", Caller: caller,
		Honey: []HoneyFile{{Path: ".keylatch/ca.pem", Content: "pem"}},
	}
	remote := &Remote{Connect: func(context.Context) (net.Conn, error) { return brokerEnd, nil }}
	child, err := remote.Start(spec)
	require.NoError(t, err)

	req := <-seen
	assert.Equal(t, self, req.User, "the account the broker verified")
	assert.Regexp(t, containerName, req.Container)
	assert.NotZero(t, req.Stdin)
	assert.NotZero(t, req.Caller)
	assert.Equal(t, server.Accepted(), req.Accepted)
	assert.Equal(t, project, req.Spec.Project)
	assert.Empty(t, req.Spec.RootDir)
	assert.Empty(t, req.Spec.EgressDir)
	assert.Empty(t, req.Spec.Honey, "the broker writes the decoys itself")
	assert.Contains(t, req.Spec.Env, "KEY=placeholder")
	assert.Contains(t, req.Spec.Env, "TEMP="+root+`\tmp`, "the run's temporary directory is its private one")
	require.NoError(t, req.check())

	_, err = os.Stat(root + `\home\.keylatch\ca.pem`)
	assert.NoError(t, err, "the decoys are in the run's private home")

	require.NoError(t, child.Signal(2))
	code, err := child.Wait()
	require.NoError(t, err)
	assert.Equal(t, 130, code)

	_, err = os.Stat(root + `\home`)
	assert.True(t, os.IsNotExist(err), "the private home is removed with the run")
	_, err = net.Dial("tcp", l.Addr().String())
	assert.Error(t, err, "the forwarder ends with the run")
}

func TestRemoteRelaysTheHelpersRefusal(t *testing.T) {
	server, _ := connectedPipe(t)
	brokerEnd, helperEnd := net.Pipe()
	go func() {
		defer func() { _ = helperEnd.Close() }()
		var req sandboxRequest
		if readSandboxFrame(newSandboxReader(helperEnd), &req) == nil {
			_ = writeSandboxFrame(helperEnd, sandboxEvent{Error: "the process runs elevated"})
		}
	}()
	l, err := (&Remote{}).ListenProxy()
	require.NoError(t, err)
	spec := Spec{
		Argv: []string{"tool"}, Project: t.TempDir(), EgressDir: t.TempDir(), RootDir: t.TempDir(),
		ProxyListener: l, ProxyPort: l.Addr().(*net.TCPAddr).Port, Caller: replayed{Conn: server},
	}
	_, err = (&Remote{Connect: func(context.Context) (net.Conn, error) { return brokerEnd, nil }}).Start(spec)
	assert.ErrorContains(t, err, "the process runs elevated")
}
