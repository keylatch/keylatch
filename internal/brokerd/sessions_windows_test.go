//go:build windows

package brokerd

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/winpeer"
)

const testUID = 1000

func newTestJobs(t *testing.T) (*winJobs, control.Peer) {
	j, peer, _ := newClockedJobs(t)
	return j, peer
}

// newClockedJobs is newTestJobs with a clock the test can advance.
func newClockedJobs(t *testing.T) (*winJobs, control.Peer, *time.Time) {
	t.Helper()
	now := time.Now()
	s := NewSessions([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	s.stat = winStat
	j := &winJobs{s: s, handles: map[string]agentJob{}}
	self, err := winpeer.Open(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	start, _ := self.Start()
	sid, _ := self.SID()
	t.Cleanup(func() {
		j.mu.Lock()
		for id := range j.handles {
			j.closeLocked(id)
		}
		j.mu.Unlock()
	})
	return j, control.Peer{UID: testUID, PID: os.Getpid(), Start: start, SID: sid}, &now
}

var host = callerkind.Result{Kind: callerkind.Host}

func register(t *testing.T, j *winJobs, p control.Peer, id string) brokerapi.Response {
	t.Helper()
	resp := j.register(p, host, id, "")
	if !resp.OK {
		t.Fatalf("register %s: %s", id, resp.Error)
	}
	return resp
}

func TestScopeFollowsJobMembership(t *testing.T) {
	j, peer := newTestJobs(t)
	register(t, j, peer, "session-one")
	member, outsider := sleeper(t), sleeper(t)
	assignToJob(t, j.handles["session-one"].h, member.Process.Pid)
	want := jobScope(testUID, "session-one")

	if got := j.scope(testUID, member.Process.Pid); got != want {
		t.Errorf("a process in the job has scope %q, want %q", got, want)
	}
	if got := j.scope(testUID, outsider.Process.Pid); got != "" {
		t.Errorf("a process outside the job has scope %q, want none", got)
	}
	if got := j.scope(testUID+1, member.Process.Pid); got != "" {
		t.Errorf("another user has scope %q, want none", got)
	}
	if !j.s.InAgentScope(want) {
		t.Error("the table must classify the session's scope as an agent scope")
	}
}

// unreadableJobs makes the jobs of ids answer no question about their
// processes until the test ends, as a job whose list cannot be read.
func unreadableJobs(t *testing.T, j *winJobs, ids ...string) {
	t.Helper()
	// A process handle is not a job: every job query on it fails.
	notAJob, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid())) //nolint:gosec // G115: a PID is non-negative
	if err != nil {
		t.Fatal(err)
	}
	j.mu.Lock()
	real := map[string]windows.Handle{}
	for _, id := range ids {
		job := j.handles[id]
		real[id], job.h = job.h, notAJob
		j.handles[id] = job
	}
	j.mu.Unlock()
	t.Cleanup(func() {
		j.mu.Lock()
		for id, h := range real {
			job := j.handles[id]
			job.h = h
			j.handles[id] = job
		}
		j.mu.Unlock()
		_ = windows.CloseHandle(notAJob)
	})
}

// A peer the broker may not open is tested against the pids its jobs list:
// one they do not list is outside them. When no list can be read the peer
// is unproven, and unproven is an agent of the user's session, never a host.
func TestScopeFailsClosedWhenMembershipIsUnknown(t *testing.T) {
	j, peer := newTestJobs(t)
	if got := j.scope(testUID, 0x7ffffff0); got != "" {
		t.Fatalf("without a session an unreadable peer has scope %q, want none", got)
	}
	register(t, j, peer, "session-one")
	if got := j.scope(testUID, 0x7ffffff0); got != "" {
		t.Fatalf("a peer its user's job does not list has scope %q, want none", got)
	}
	unreadableJobs(t, j, "session-one")
	if got := j.scope(testUID, 0x7ffffff0); got != jobScope(testUID, "session-one") {
		t.Fatalf("an unreadable peer of a user with a live session has scope %q, want the session's", got)
	}
}

func TestOnlyTheLauncherEndsTheSessionAndEndingStopsTheJob(t *testing.T) {
	j, peer := newTestJobs(t)
	register(t, j, peer, "session-one")
	member := sleeper(t)
	assignToJob(t, j.handles["session-one"].h, member.Process.Pid)

	other := peer
	other.PID = member.Process.Pid
	if resp := j.end(other, "session-one"); resp.OK || resp.Code != brokerapi.CodeRefused {
		t.Fatalf("a process that is not the launcher ended the session: %+v", resp)
	}
	if resp := j.end(peer, "session-one"); !resp.OK {
		t.Fatalf("the launcher could not end the session: %s", resp.Error)
	}
	done := make(chan error, 1)
	go func() { done <- member.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ending the session left its process running")
	}
	if got := j.scope(testUID, os.Getpid()); got != "" {
		t.Fatalf("after the session ended the launcher has scope %q", got)
	}
}

func TestRegisterRefusals(t *testing.T) {
	j, peer := newTestJobs(t)
	agent := callerkind.Result{Kind: callerkind.Agent}
	if resp := j.register(peer, agent, "session-one", ""); resp.OK || resp.Code != brokerapi.CodeRefused {
		t.Errorf("an agent registered a session: %+v", resp)
	}
	if resp := j.register(peer, host, "session-one", "/user.slice/x"); resp.OK || resp.Code != brokerapi.CodeBadRequest {
		t.Errorf("a control group was accepted on Windows: %+v", resp)
	}
	register(t, j, peer, "session-one")
	if resp := j.register(peer, host, "session-one", ""); resp.OK {
		t.Error("a live session id was registered twice")
	}
	if len(j.handles) != 1 {
		t.Errorf("%d job handles, want 1", len(j.handles))
	}
}

func TestHarnessStaysAnAgentAfterItsLauncherDies(t *testing.T) {
	j, peer, now := newClockedJobs(t)
	launcher := sleeper(t)
	p, err := winpeer.Open(launcher.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	peer.PID = launcher.Process.Pid
	peer.Start, _ = p.Start()
	p.Close()
	register(t, j, peer, "session-one")
	member := sleeper(t)
	assignToJob(t, j.handles["session-one"].h, member.Process.Pid)

	_ = launcher.Process.Kill()
	_ = launcher.Wait()
	*now = now.Add(SessionTTL + time.Hour)
	if got := j.scope(testUID, member.Process.Pid); got != jobScope(testUID, "session-one") {
		t.Fatalf("a harness in the job of a dead session has scope %q, want the session's", got)
	}

	j.mu.Lock()
	j.sweepLocked()
	j.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- member.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep left the harness of a dead launcher running")
	}
	if len(j.handles) != 0 {
		t.Fatalf("the sweep kept %d jobs", len(j.handles))
	}
}

// launcherSession registers a session whose launcher is a separate process.
func launcherSession(t *testing.T, j *winJobs, peer control.Peer, id string) (*exec.Cmd, control.Peer) {
	t.Helper()
	launcher := sleeper(t)
	p, err := winpeer.Open(launcher.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	peer.PID = launcher.Process.Pid
	peer.Start, _ = p.Start()
	register(t, j, peer, id)
	return launcher, peer
}

func TestSessionPastItsTTLStaysLiveWhileTheLauncherRuns(t *testing.T) {
	j, peer, now := newClockedJobs(t)
	_, _ = launcherSession(t, j, peer, "session-one")
	*now = now.Add(SessionTTL + time.Hour)
	if !j.s.registered("session-one") || !j.s.InAgentScope(jobScope(testUID, "session-one")) {
		t.Fatal("a session lapsed under its running launcher")
	}
	j.mu.Lock()
	j.sweepLocked()
	j.mu.Unlock()
	if len(j.handles) != 1 {
		t.Fatal("the sweep closed the job of a session whose launcher runs")
	}
}

func TestSessionPastItsTTLLapsesWhenTheLauncherIsGone(t *testing.T) {
	j, peer, now := newClockedJobs(t)
	launcher, _ := launcherSession(t, j, peer, "session-one")
	_ = launcher.Process.Kill()
	_ = launcher.Wait()
	*now = now.Add(SessionTTL + time.Hour)
	if j.s.registered("session-one") || j.s.InAgentScope(jobScope(testUID, "session-one")) {
		t.Fatal("a session outlived its launcher and its TTL")
	}
}

func TestPeerStartIsADecimalString(t *testing.T) {
	_, peer := newTestJobs(t)
	if n, err := strconv.ParseUint(peer.Start, 10, 64); err != nil || n == 0 {
		t.Fatalf("peer start %q is not a nonzero decimal", peer.Start)
	}
}

func TestUnprovenPeerFallsBackToTheFirstSession(t *testing.T) {
	j, peer := newTestJobs(t)
	register(t, j, peer, "session-b")
	register(t, j, peer, "session-a")
	unreadableJobs(t, j, "session-a", "session-b")
	if got := j.scope(testUID, 0x7ffffff0); got != jobScope(testUID, "session-a") {
		t.Fatalf("the fallback scope is %q, want the first session by id", got)
	}
}
