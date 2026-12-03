//go:build darwin || linux

package contained

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// filePeerUID is the identify function of the tests that run a real launcher
// with a socket pair as the caller: the kernel's word for the other end, without
// the checks callerIdentifier adds, which a pair of sockets cannot meet.
func filePeerUID(f *os.File) (uint32, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var serr error
	if err := raw.Control(func(fd uintptr) { uid, _, serr = socketPeerCred(int(fd)) }); err != nil { //nolint:gosec // G115: a descriptor fits in int
		return 0, err
	}
	return uid, serr
}

func connFile(t *testing.T, c net.Conn) *os.File {
	t.Helper()
	f, err := c.(interface{ File() (*os.File, error) }).File()
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// Only a connection accepted on the broker's socket names a caller. The kernel
// names the listener's owner for a client-side socket, so a descriptor connected
// to any other service of any account would otherwise make a run as that
// account.
func TestCallerIdentifierTakesOnlyAnAcceptedConnectionOnTheBrokersSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "kli")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	brokerPath := filepath.Join(dir, "broker.sock")
	foreignPath := filepath.Join(dir, "foreign.sock")
	listen := func(path string) *net.UnixListener {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Skipf("this host does not let tests create Unix sockets: %v", err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	broker, foreign := listen(brokerPath), listen(foreignPath)
	identify := callerIdentifier(brokerPath)
	me := uint32(os.Getuid()) //nolint:gosec // G115: a uid fits

	// A client of the broker's own socket, and the connection the broker accepts.
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: brokerPath, Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	accepted, err := broker.AcceptUnix()
	require.NoError(t, err)
	t.Cleanup(func() { _ = accepted.Close() })

	t.Run("a connection accepted on the broker's socket", func(t *testing.T) {
		uid, err := identify(connFile(t, accepted))
		require.NoError(t, err)
		assert.Equal(t, me, uid)
	})

	t.Run("a client socket connected to another listener", func(t *testing.T) {
		other, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: foreignPath, Net: "unix"})
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.Close() })
		_, err = identify(connFile(t, other))
		assert.ErrorIs(t, err, errNotAccepted, "the kernel names the listener's owner for it")
	})

	t.Run("a client socket connected to the broker's own socket", func(t *testing.T) {
		_, err := identify(connFile(t, client))
		assert.ErrorIs(t, err, errNotAccepted, "it is the client's end, not the broker's accepted one")
	})

	t.Run("a connection accepted on another listener", func(t *testing.T) {
		other, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: foreignPath, Net: "unix"})
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.Close() })
		got, err := foreign.AcceptUnix()
		require.NoError(t, err)
		t.Cleanup(func() { _ = got.Close() })
		_, err = identify(connFile(t, got))
		assert.ErrorIs(t, err, errNotAccepted, "it is bound to a path that is not the broker's")
	})

	t.Run("a socket pair", func(t *testing.T) {
		a, _ := unixPair(t)
		_, err := identify(connFile(t, a))
		assert.ErrorIs(t, err, errNotAccepted)
	})

	t.Run("the listener itself", func(t *testing.T) {
		f, err := broker.File()
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		_, err = identify(f)
		assert.ErrorIs(t, err, errNotAccepted)
	})

	t.Run("a datagram socket", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		require.NoError(t, err)
		f := os.NewFile(uintptr(fd), "dgram") //nolint:gosec // G115: a descriptor fits
		t.Cleanup(func() { _ = f.Close() })
		_, err = identify(f)
		assert.ErrorIs(t, err, errNotAccepted)
	})

	t.Run("a file that is no socket", func(t *testing.T) {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		_, err = identify(f)
		assert.Error(t, err)
	})
}
