//go:build linux

package brokerd

import (
	"fmt"
	"io/fs"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scopeOf(uid uint32, id string) string {
	return "/user.slice/user-" + strconv.Itoa(int(uid)) + ".slice/user@" + strconv.Itoa(int(uid)) + ".service/app.slice/keylatch-agent-" + id + scopeSuffix
}

// fillSessions registers n sessions for uid and returns their ids.
func fillSessions(t *testing.T, s *Sessions, uid uint32, n int) []string {
	t.Helper()
	var ids []string
	for i := range n {
		id := fmt.Sprintf("agent-%06d", i)
		_, err := s.register(uid, id, scopeOf(uid, id), Launcher{PID: 100 + i, Start: 7})
		require.NoError(t, err)
		ids = append(ids, id)
	}
	return ids
}

func TestAFilledCapOfDeadSessionsIsReapedAndALiveOneIsKept(t *testing.T) {
	s, _ := newSessions()
	// The launcher of every session is still running: it is the scope that says
	// the agent is gone.
	fakeProcs(s, map[int]fakeProc{})
	s.stat = func(int) (int, uint64, error) { return 1, 7, nil }
	live := map[string]bool{}
	s.members = func(cgroup string) (int, error) {
		for id, ok := range live {
			if ok && cgroup == scopeOf(1000, id) {
				return 1, nil
			}
		}
		return 0, nil
	}
	ids := fillSessions(t, s, 1000, MaxSessionsPerUser)
	for _, id := range ids {
		s.mu.Lock()
		s.use(id)
		s.mu.Unlock()
	}
	keep := ids[3]
	live[keep] = true

	// Every other session's agent has ended: the new registration reaps them.
	_, err := s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.NoError(t, err)
	s.mu.Lock()
	_, kept := s.scopes[keep]
	count := len(s.scopes)
	s.mu.Unlock()
	assert.True(t, kept, "a session whose scope still holds a process is not evicted")
	assert.Equal(t, 2, count, "the live session and the new one")
}

func TestACapOfLiveUsedSessionsStillRefusesTheNextOne(t *testing.T) {
	s, _ := newSessions()
	s.stat = func(int) (int, uint64, error) { return 1, 7, nil }
	s.members = func(string) (int, error) { return 2, nil }
	for _, id := range fillSessions(t, s, 1000, MaxSessionsPerUser) {
		s.mu.Lock()
		s.use(id)
		s.mu.Unlock()
	}
	_, err := s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "end one first")

	// Another user's slots are theirs: they are not counted against this one.
	_, err = s.register(1001, "agent-other", scopeOf(1001, "agent-other"), Launcher{PID: 901, Start: 7})
	require.NoError(t, err)
}

func TestARegistrationThatWasNeverUsedExpires(t *testing.T) {
	s, now := newSessions()
	// The registering process stays alive and its scope is never filled: a squat.
	s.stat = func(int) (int, uint64, error) { return 1, 7, nil }
	s.members = func(string) (int, error) { return 0, nil }
	fillSessions(t, s, 1000, MaxSessionsPerUser)

	*now = now.Add(unusedSessionWindow - time.Minute)
	_, err := s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.Error(t, err, "a registration that is still young holds its slot")

	*now = now.Add(2 * time.Minute)
	_, err = s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.NoError(t, err, "after the window an idle registration gives its slot up")
}

func TestAUsedSessionWhoseLauncherIsGoneIsReapedWhenTheScopeCannotBeRead(t *testing.T) {
	s, _ := newSessions()
	alive := true
	s.stat = func(pid int) (int, uint64, error) {
		if pid == 100 && !alive {
			return 0, 0, fs.ErrNotExist
		}
		return 1, 7, nil
	}
	s.members = func(string) (int, error) { return 0, fs.ErrNotExist }
	ids := fillSessions(t, s, 1000, MaxSessionsPerUser)
	for _, id := range ids {
		s.mu.Lock()
		s.use(id)
		s.mu.Unlock()
	}
	_, err := s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.Error(t, err, "every launcher is running")
	alive = false
	_, err = s.register(1000, "agent-new", scopeOf(1000, "agent-new"), Launcher{PID: 900, Start: 7})
	require.NoError(t, err)
}
