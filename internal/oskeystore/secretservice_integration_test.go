//go:build linux

package oskeystore

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

func privateSecretBus(t *testing.T) (context.Context, string, []string) {
	t.Helper()
	busBin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	home := t.TempDir()
	runtimeDir := filepath.Join(home, "runtime")
	require.NoError(t, os.Mkdir(runtimeDir, 0o700))
	childEnv := []string{"HOME=" + home, "XDG_DATA_HOME=" + filepath.Join(home, "data"), "XDG_RUNTIME_DIR=" + runtimeDir}
	bus := exec.CommandContext(ctx, busBin, "--session", "--nofork", "--print-address=1")
	bus.Env = childEnv
	stdout, err := bus.StdoutPipe()
	require.NoError(t, err)
	startSecretProcess(t, bus)
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		// Sandboxes that forbid unix sockets cannot start the bus; CI must not skip.
		if os.Getenv("CI") == "" {
			t.Skip("private bus did not start")
		}
		t.Fatal("private bus did not publish its address")
	}
	return ctx, scanner.Text(), childEnv
}

func startSecretProcess(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	cmd.WaitDelay = 5 * time.Second
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
}

// Exported for the external contract test, which cannot import this package's internals.
var (
	PrivateSecretBus   = privateSecretBus
	StartSecretProcess = startSecretProcess
)

const SecretsName = secretsName

type privatePrompt struct {
	conn        *dbus.Conn
	foreign     *dbus.Conn
	destination string
	body        []any
}

func (p *privatePrompt) Prompt(string) *dbus.Error {
	if p.foreign != nil {
		p.foreign.Send(&dbus.Message{
			Type: dbus.TypeSignal,
			Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldDestination: dbus.MakeVariant(p.destination),
				dbus.FieldPath:        dbus.MakeVariant(dbus.ObjectPath("/prompt/1")),
				dbus.FieldInterface:   dbus.MakeVariant(promptIface),
				dbus.FieldMember:      dbus.MakeVariant("Completed"),
				dbus.FieldSignature:   dbus.MakeVariant(dbus.ParseSignatureMust("bv")),
			},
			Body: []any{false, dbus.MakeVariant("forged")},
		}, nil)
	}
	if p.body != nil {
		_ = p.conn.Emit("/prompt/1", promptIface+".Completed", p.body...)
	}
	return nil
}

func (*privatePrompt) Dismiss() *dbus.Error { return nil }

func TestSecretServicePromptValidatesReplies(t *testing.T) {
	_, address, _ := privateSecretBus(t)
	for _, tc := range []struct {
		name      string
		body      []any
		foreign   bool
		dismissed bool
		wantErr   string
	}{
		{name: "accepted", body: []any{false, dbus.MakeVariant("")}},
		{name: "dismissed", body: []any{true, dbus.MakeVariant("")}, dismissed: true},
		{name: "missing result", body: []any{false}, wantErr: "malformed"},
		{name: "wrong dismissal type", body: []any{"false", dbus.MakeVariant("")}, wantErr: "malformed"},
		{name: "foreign sender", foreign: true, wantErr: "no answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			connect := func() *dbus.Conn {
				conn, err := dbus.Connect(address)
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				return conn
			}
			server := connect()
			owner, err := server.RequestName(secretsName, dbus.NameFlagDoNotQueue)
			require.NoError(t, err)
			require.Equal(t, dbus.RequestNameReplyPrimaryOwner, owner)
			prompt := &privatePrompt{conn: server, body: tc.body}
			if tc.foreign {
				prompt.foreign = connect()
			}
			client := &dbusConn{conn: connect(), owner: server.Names()[0]}
			prompt.destination = client.conn.Names()[0]
			require.NoError(t, server.Export(prompt, "/prompt/1", promptIface))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			dismissed, err := client.prompt(ctx, "/prompt/1")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.dismissed, dismissed)
			}
		})
	}
}
