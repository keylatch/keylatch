package contained

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// runMarkerEnv names the variable that tags every process of a run; the
// marker finds descendants that were orphaned before they could be followed.
const runMarkerEnv = "KEYLATCH_CONTAINED_RUN"

// procZombie is the kernel's state of a process that ended and is not yet reaped.
const procZombie = 5

// procKey identifies one process for its whole life: a pid alone is reused.
type procKey struct {
	pid   int32
	start unix.Timeval
}

// runReaper ends every process of a run. macOS has no subreaper and no
// cgroup, and a process that leaves the process group or is orphaned is
// adopted by launchd, so the run's processes are followed by parentage and by
// process group while they are alive, and recognised by the marker in their
// environment when orphaned. A process that is forked, loses its parent,
// leaves the group and re-executes with a cleared environment between two
// scans (20 ms) is not seen: the rest of the tree is.
type runReaper struct {
	marker   string
	uid      uint32
	launched unix.Timeval

	mu      sync.Mutex
	rootPid int
	members map[procKey]bool
	seen    map[procKey]bool
	stop    chan struct{}
	done    chan struct{}
	closed  sync.Once
}

// newRunReaper starts following the run; call it before the run's first
// process is started so that no process predates the reaper.
func newRunReaper(marker string) *runReaper {
	now := time.Now()
	r := &runReaper{
		marker: marker, uid: uint32(os.Getuid()), //nolint:gosec // G115: a uid is never negative
		launched: unix.NsecToTimeval(now.Add(-time.Second).UnixNano()),
		members:  map[procKey]bool{}, seen: map[procKey]bool{}, stop: make(chan struct{}), done: make(chan struct{}),
	}
	go func() {
		defer close(r.done)
		for {
			select {
			case <-r.stop:
				return
			case <-time.After(20 * time.Millisecond):
				_, _ = r.scan()
			}
		}
	}()
	return r
}

// begin records the run's first process. It fails when the process exists and
// cannot be read, because the run could not be followed.
func (r *runReaper) begin(p *os.Process) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rootPid = p.Pid
	var err error
	for range 5 {
		var kp *unix.KinfoProc
		if kp, err = unix.SysctlKinfoProc("kern.proc.pid", p.Pid); err == nil {
			r.members[procKey{kp.Proc.P_pid, kp.Proc.P_starttime}] = true
			return nil
		}
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("contained: the sandbox process cannot be followed: %w", err)
}

// scan adds every live process that descends from, shares a process group
// with, or is marked as part of the run, forgets the ones that have ended and
// returns the live members. An error means the process table could not be read.
func (r *runReaper) scan() ([]procKey, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("contained: list processes: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	procs := all[:0]
	alive := make(map[procKey]bool, len(all))
	for _, p := range all {
		if p.Proc.P_stat != procZombie {
			procs = append(procs, p)
			alive[procKey{p.Proc.P_pid, p.Proc.P_starttime}] = true
		}
	}
	for k := range r.members {
		if !alive[k] {
			delete(r.members, k)
		}
	}
	for k := range r.seen {
		if !alive[k] {
			delete(r.seen, k)
		}
	}
	for grew := true; grew; {
		grew = false
		groups := r.memberGroups(procs)
		for _, p := range procs {
			k := procKey{p.Proc.P_pid, p.Proc.P_starttime}
			if r.members[k] || !r.after(k) {
				continue
			}
			if r.parentIsMember(p.Eproc.Ppid) || (groups[p.Eproc.Pgid] && p.Eproc.Pcred.P_ruid == r.uid) || r.marked(p, k) {
				r.members[k] = true
				grew = true
			}
		}
	}
	live := make([]procKey, 0, len(r.members))
	for k := range r.members {
		live = append(live, k)
	}
	return live, nil
}

// memberGroups are the process groups the known members belong to.
func (r *runReaper) memberGroups(procs []unix.KinfoProc) map[int32]bool {
	groups := map[int32]bool{}
	for _, p := range procs {
		if r.members[procKey{p.Proc.P_pid, p.Proc.P_starttime}] {
			groups[p.Eproc.Pgid] = true
		}
	}
	return groups
}

func (r *runReaper) after(k procKey) bool {
	s, e := k.start, r.launched
	return s.Sec > e.Sec || (s.Sec == e.Sec && s.Usec >= e.Usec)
}

func (r *runReaper) parentIsMember(ppid int32) bool {
	for k := range r.members {
		if k.pid == ppid {
			return true
		}
	}
	return false
}

// marked reports whether an orphan of this user carries the run's marker. Each
// process is read once: its environment at exec never changes.
func (r *runReaper) marked(p unix.KinfoProc, k procKey) bool {
	if p.Eproc.Ppid != 1 || p.Eproc.Pcred.P_ruid != r.uid || r.seen[k] {
		return false
	}
	raw, err := unix.SysctlRaw("kern.procargs2", int(k.pid))
	if err == nil || errors.Is(err, syscall.ESRCH) {
		r.seen[k] = true
	}
	return err == nil && bytes.Contains(raw, []byte(runMarkerEnv+"="+r.marker+"\x00"))
}

// sameProcess reports whether pid still names the process k, so that a pid
// reused since the scan is not killed.
func sameProcess(k procKey) bool {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", int(k.pid))
	return err == nil && p.Proc.P_starttime == k.start
}

// killAll ends every process of the run, repeating until a pass finds none:
// a dying process may have forked just before it was killed. When the process
// table cannot be read the run's process group is killed and the pass retried.
func (r *runReaper) killAll() {
	for range 50 {
		live, err := r.scan()
		if err != nil {
			r.mu.Lock()
			root := r.rootPid
			r.mu.Unlock()
			if root > 0 {
				_ = syscall.Kill(-root, syscall.SIGKILL)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if len(live) == 0 {
			return
		}
		for _, k := range live {
			if sameProcess(k) {
				_ = syscall.Kill(int(k.pid), syscall.SIGKILL)
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// close ends the run's processes and stops following them.
func (r *runReaper) close() {
	r.closed.Do(func() {
		r.killAll()
		close(r.stop)
		<-r.done
	})
}
