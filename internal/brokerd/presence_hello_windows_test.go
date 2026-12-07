package brokerd

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTheBrokersHelloKeysAreReadThroughTheCheckedHandle(t *testing.T) {
	keys := newAdminDirKeys(t.TempDir(), func(uint32) (string, bool) { return "S-1-5-21-1-2-3-1001", true })
	require.NotNil(t, keys.CheckOwner, "the directory's owner is checked")
	require.NotNil(t, keys.ReadKey, "each key is read from the handle that was checked")
}

func TestAHelloKeyThatIsNotAnAdministratorsIsNotUsedAndNeverFallsBackToThePassword(t *testing.T) {
	foreign := DirKeys{
		Dir:        t.TempDir(),
		NameOf:     func(uint32) (string, bool) { return "S-1-5-21-1-2-3-1001", true },
		CheckOwner: func(string) error { return nil },
		ReadKey: func(p string) ([]byte, error) {
			return nil, vetOwnedByAdmin(p, false, "S-1-5-21-1-2-3-1001")
		},
	}
	_, err := foreign.PresenceKey(1)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoPresenceKey))

	h := &HelloPresence{Keys: foreign}
	err = h.Verify(context.Background(), Subject{UID: 1, Answer: []byte("hello:x")}, "service.release", "")
	require.ErrorIs(t, err, ErrPresenceUnavailable, "a planted key is not used to verify a signature")

	// A key that cannot be trusted counts as enrolled, so presence asks for Hello
	// and the password prompt is not a way around it.
	w := &WindowsPresence{Hello: h}
	err = w.Verify(context.Background(), Subject{UID: 1}, "service.release", "")
	require.ErrorIs(t, err, ErrHelloRequired)

	// A reparse point is refused the same way.
	link := foreign
	link.ReadKey = func(p string) ([]byte, error) { return nil, vetOwnedByAdmin(p, true, sidAdminsGroup) }
	_, err = link.PresenceKey(1)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "junction")
}
