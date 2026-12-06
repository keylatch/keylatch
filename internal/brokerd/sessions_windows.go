//go:build windows

package brokerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/winpeer"
)

// winJobs holds the job object of every registered Windows agent session. A
// peer is an agent when its process is in the job of one of its user's live
// sessions. A process cannot leave a job and the job allows no breakaway, so
// the harness and everything it starts stay in it.
type winJobs struct {
	s *Sessions

	// mu guards handles. Classification holds it for reading while it queries a
	// handle, so ending a session cannot close a handle under it.
	mu      sync.RWMutex
	handles map[string]agentJob
}

// agentJob is the job of one session, kept while the broker still holds it
// whether or not the session is live: a harness that outlives its launcher
// stays an agent until the job is reaped.
type agentJob struct {
	h      windows.Handle
	uid    uint32
	cgroup string
}

// sweepEvery is how often the jobs of ended and dead sessions are reaped.
const sweepEvery = 30 * time.Second

// bindSessions makes the session table classify by job membership: it stamps
// every identified peer with the scope of the session whose job holds it, and
// returns the wrapper that serves session registration and ending with a job.
func bindSessions(cfg *Config, s *Sessions) func(control.Extension) control.Extension {
	j := &winJobs{s: s, handles: map[string]agentJob{}}
	s.stat = winStat
	s.background = j.sweepLoop
	inner := cfg.Identify
	cfg.Identify = func(c control.Conn) (*Identity, error) {
		id, err := inner(c)
		if err != nil {
			return nil, err
		}
		id.Cgroup = j.scope(id.UID, id.PID)
		return id, nil
	}
	return func(next control.Extension) control.Extension { return &winSessionExt{j: j, next: next} }
}

// winStat is Sessions.stat for Windows: the parent and creation time of pid. A
// process that has exited but is still held open by another handle does not
// exist.
func winStat(pid int) (int, uint64, error) {
	p, err := winpeer.Open(pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return 0, 0, fs.ErrNotExist
	}
	if err != nil {
		return 0, 0, err
	}
	defer p.Close()
	if !p.Alive() {
		return 0, 0, fs.ErrNotExist
	}
	start, err := p.Start()
	if err != nil {
		return 0, 0, err
	}
	n, err := strconv.ParseUint(start, 10, 64)
	return p.ParentPID(), n, err
}

// jobScope is the session's name in the table. The table validates a scope as a
// per-user path ending in the session id.
func jobScope(uid uint32, id string) string {
	return "/user-" + uidString(uid) + ".slice/" + scopePrefix + id + scopeSuffix
}

// scope returns the scope of the session of uid whose job holds the process
// pid, or "" when it is in none. The broker tests every job it still holds for
// uid. A user with a job whose peer cannot be tested counts as in one of them:
// unproven is an agent, never a host. The first job by session id stands for the
// session in that case, so the audit trail is stable.
func (j *winJobs) scope(uid uint32, pid int) string {
	j.mu.RLock()
	defer j.mu.RUnlock()
	var jobs []string
	for id, job := range j.handles {
		if job.uid == uid {
			jobs = append(jobs, id)
		}
	}
	if len(jobs) == 0 {
		return ""
	}
	slices.Sort(jobs)
	// The broker service may not open another account's process; it reads
	// the jobs it created instead, which list their processes' pids.
	inJob := func(job windows.Handle) (bool, error) {
		ids, err := jobProcessIDs(job)
		return slices.Contains(ids, uint32(pid)), err //nolint:gosec // G115: a PID is non-negative
	}
	if proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)); err == nil { //nolint:gosec // G115: see above
		defer func() { _ = windows.CloseHandle(proc) }()
		inJob = func(job windows.Handle) (bool, error) { return IsProcessInJob(proc, job) }
	}
	unproven := ""
	for _, id := range jobs {
		job := j.handles[id]
		in, err := inJob(job.h)
		switch {
		case err != nil:
			if unproven == "" {
				unproven = job.cgroup
			}
		case in:
			return job.cgroup
		}
	}
	return unproven
}

func (s *Sessions) registered(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scopes[id]
	if ok && s.live(sc) {
		s.use(sc.id)
		return true
	}
	return false
}

// winSessionExt serves session.register and session.end with a job object and
// leaves every other operation to the broker's own extension.
type winSessionExt struct {
	j    *winJobs
	next control.Extension
}

func (e *winSessionExt) Handle(ctx context.Context, conn control.Conn, peer control.Peer, res callerkind.Result, raw []byte) bool {
	op, ok := brokerapi.OpOf(raw)
	if !ok || (op != brokerapi.OpSessionRegister && op != brokerapi.OpSessionEnd) {
		return e.next.Handle(ctx, conn, peer, res, raw)
	}
	var resp brokerapi.Response
	req, err := brokerapi.Decode(raw)
	switch {
	case err != nil:
		resp = fail(brokerapi.CodeBadRequest, exitcode.UserError, err)
	case op == brokerapi.OpSessionRegister:
		resp = e.j.register(peer, res, req.Session.ID, req.Session.Cgroup)
	default:
		resp = e.j.end(peer, req.Session.ID)
	}
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
	return true
}

// register records the session, creates its job and returns the ticket and the
// job's name. An agent session cannot register another.
func (j *winJobs) register(peer control.Peer, res callerkind.Result, id, cgroup string) brokerapi.Response {
	if res.Kind == callerkind.Agent {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, errors.New("an agent session cannot start another"))
	}
	if cgroup != "" {
		return fail(brokerapi.CodeBadRequest, exitcode.UserError, errors.New("a Windows session names no control group"))
	}
	ticket, l, err := j.s.RegisterFor(peer, id, jobScope(peer.UID, id))
	if err != nil {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, err)
	}
	name := agentJobName(id)
	job, err := newAgentJob(name, peer.SID)
	slog.Info("an agent session's job object", "job", name, "account", peer.SID, "pid", peer.PID, "error", err)
	if err != nil {
		j.s.EndBy(peer, id)
		return fail(brokerapi.CodeUnavailable, exitcode.OperationFailed, err)
	}
	j.mu.Lock()
	j.handles[id] = agentJob{h: job, uid: peer.UID, cgroup: jobScope(peer.UID, id)}
	j.sweepLocked()
	j.mu.Unlock()
	return brokerapi.Response{OK: true, Session: &brokerapi.SessionInfo{ID: id, Ticket: ticket, PID: l.PID, Start: l.Start, Job: name}}
}

// end forgets the session and stops every process left in its job. Only the
// launcher that registered the session may end it.
func (j *winJobs) end(peer control.Peer, id string) brokerapi.Response {
	if !j.s.EndBy(peer, id) {
		return fail(brokerapi.CodeRefused, exitcode.SecurityBlock, fmt.Errorf("only the launcher that registered session %s can end it", id))
	}
	j.mu.Lock()
	j.closeLocked(id)
	j.mu.Unlock()
	return brokerapi.Response{OK: true}
}

// sweepLocked closes the job of every session that has left the table or is no
// longer live: it expired and its launcher is gone.
func (j *winJobs) sweepLocked() {
	for id := range j.handles {
		if !j.s.registered(id) {
			j.closeLocked(id)
		}
	}
}

// sweepLoop reaps the jobs of dead launchers until ctx is done, which is the
// server's lifetime, so a harness that outlived its launcher is stopped once
// the session lapses.
func (j *winJobs) sweepLoop(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			j.mu.Lock()
			j.sweepLocked()
			j.mu.Unlock()
		}
	}
}

func (j *winJobs) closeLocked(id string) {
	if job, ok := j.handles[id]; ok {
		delete(j.handles, id)
		_ = windows.TerminateJobObject(job.h, 1)
		_ = windows.CloseHandle(job.h)
	}
}
