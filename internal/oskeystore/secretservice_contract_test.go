//go:build linux

package oskeystore_test

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/oskeystore/oskeystoretest"
)

func TestSecretServiceContract(t *testing.T) {
	keyringBin, err := exec.LookPath("gnome-keyring-daemon")
	if err != nil {
		t.Skip("gnome-keyring-daemon is unavailable")
	}
	ctx, address, childEnv := oskeystore.PrivateSecretBus(t)
	keyring := exec.CommandContext(ctx, keyringBin, "--foreground", "--unlock", "--components=secrets")
	keyring.Env = append(childEnv, "DBUS_SESSION_BUS_ADDRESS="+address)
	keyring.Stdin = strings.NewReader("private test keyring password")
	oskeystore.StartSecretProcess(t, keyring)
	probe, err := dbus.Connect(address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = probe.Close() })
	require.Eventually(t, func() bool {
		var ready bool
		err := probe.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, oskeystore.SecretsName).Store(&ready)
		return err == nil && ready
	}, 5*time.Second, 20*time.Millisecond, "private Secret Service did not start")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", address)
	oskeystore.AllowOSKeystore(t)
	store, err := oskeystore.Default()
	require.NoError(t, err)
	require.Equal(t, "secret-service", store.Name())
	require.NoError(t, oskeystore.Probe(ctx, store))
	oskeystoretest.RunContract(t, func(*testing.T) oskeystore.Store { return store }, oskeystoretest.ContractOptions{})
}
