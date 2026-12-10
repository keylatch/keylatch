package vmtunnel

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoveService(t *testing.T) {
	needModes(t)
	svc := Service{Name: "devbox", Argv: []string{"/usr/bin/ssh", "-N", "devbox"}}
	for name, tc := range map[string]struct {
		manager func(dir string, ctl CtlFunc) Manager
		file    string
		stop    string
	}{
		"systemd": {func(d string, c CtlFunc) Manager { return Systemd{Dir: d, Ctl: c} }, UnitName("devbox"), "disable --now " + UnitName("devbox")},
		"launchd": {func(d string, c CtlFunc) Manager { return Launchd{Dir: d, Logs: d, Ctl: c} }, Label("devbox") + ".plist", "unload "},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var calls []string
			m := tc.manager(dir, func(a ...string) ([]byte, error) {
				calls = append(calls, strings.Join(a, " "))
				return nil, nil
			})
			require.NoError(t, m.Remove("devbox"), "nothing installed is not an error")
			assert.Empty(t, calls)

			require.NoError(t, m.Install(svc))
			other := filepath.Join(dir, "other")
			require.NoError(t, os.WriteFile(other, nil, 0o600))
			calls = nil
			require.NoError(t, m.Remove("devbox"))
			require.NotEmpty(t, calls)
			assert.True(t, strings.HasPrefix(calls[0], tc.stop), calls[0])
			assert.NoFileExists(t, filepath.Join(dir, tc.file))
			assert.FileExists(t, other)
		})
	}
}

func TestInstallServiceReportsTheServiceManager(t *testing.T) {
	needModes(t)
	refuse := func(...string) ([]byte, error) { return []byte("no bus\n"), errors.New("exit 1") }
	svc := Service{Name: "devbox", Argv: []string{"/usr/bin/ssh", "-N", "devbox"}}
	assert.ErrorContains(t, Systemd{Dir: t.TempDir(), Ctl: refuse}.Install(svc), "no bus")
	assert.ErrorContains(t, Launchd{Dir: t.TempDir(), Logs: "/l", Ctl: refuse}.Install(svc), "no bus")
}

func TestStoreRemove(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "keylatch")}
	require.NoError(t, s.Remove("devbox"), "no list is not an error")
	for i, n := range []string{"beta", "alpha"} {
		require.NoError(t, s.Put(Guest{Name: n, User: "me", Host: n, SSHPort: 22, HostPort: 21000 + i, GuestPort: 22000 + i}))
		require.NoError(t, os.MkdirAll(filepath.Dir(s.KeyPath(n)), 0o700))
		require.NoError(t, os.WriteFile(s.KeyPath(n), []byte("key"), 0o600))
		require.NoError(t, os.WriteFile(s.KnownHostsPath(n), []byte("host"), 0o600))
	}
	all, err := s.All()
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, "alpha", all[0].Name)
	assert.Equal(t, Target{User: "me", Host: "alpha", Port: 22}, all[0].Target())

	require.NoError(t, s.Remove("alpha"))
	require.NoError(t, s.RemoveFiles("alpha"))
	assert.NoFileExists(t, s.KeyPath("alpha"))
	assert.FileExists(t, s.KeyPath("beta"), "another VM's key stays")
	_, found, err := s.Get("beta")
	require.NoError(t, err)
	assert.True(t, found)

	require.NoError(t, s.Remove("beta"))
	require.NoError(t, s.RemoveFiles("beta"))
	assert.NoFileExists(t, s.Path())
	assert.NoDirExists(t, filepath.Join(s.Dir, "vm"))
}

func TestRandomPortsStayBelowTheSystemsOwn(t *testing.T) {
	ports, err := RandomPorts(500)
	require.NoError(t, err)
	seen := map[int]bool{}
	for _, p := range ports {
		assert.False(t, seen[p], "port %d twice", p)
		seen[p] = true
		assert.GreaterOrEqual(t, p, 20000)
		assert.Less(t, p, 32768, "Linux hands out ports from here for outgoing connections")
	}
}
