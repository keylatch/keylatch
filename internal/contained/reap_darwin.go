package contained

import (
	"bytes"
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
// adopted by launchd, so the run's processes are followed by parentage while
// they are alive and recognised by the marker in their environment when not.
type runReaper struct {
	marker string
	uid    uint32

	mu      sync.Mutex
	root    procKey
	members map[procKey]bool
	seen    map[procKey]bool
	stop    chan struct{}
	done    chan struct{}
}

func newRunReaper(marker string) *runReaper {
	return &runReaper{marker: marker, uid: uint32(os.Getuid()), members: map[procKey]bool{}, seen: map[procKey]bool{}, stop: make(chan struct{}), done: make(chan struct{})} //nolint:gosec // G115: a uid is never negative
}

// begin starts following the run once its first process exists.
func (r *runReaper) begin(pid int) {
	r.mu.Lock()
	if p, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		r.root = procKey{p.Proc.P_pid, p.Proc.P_starttime}
		r.members[r.root] = true
	}
	r.mu.Unlock()
	go func() {
		defer close(r.done)
		for {
			select {
			case <-r.stop:
				return
			case <-time.After(20 * time.Millisecond):
				r.scan()
			}
		}
	}()
}

// scan adds every live process that descends from, or is marked as part of,
// the run and forgets the members that have ended.
func (r *runReaper) scan() []procKey {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil || r.root.pid == 0 {
		return nil
	}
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
	for grew := true; grew; {
		grew = false
		for _, p := range procs {
			k := procKey{p.Proc.P_pid, p.Proc.P_starttime}
			if r.members[k] || !r.after(k) {
				continue
			}
			if r.parentIsMember(p.Eproc.Ppid) || r.marked(p, k) {
				r.members[k] = true
				grew = true
			}
		}
	}
	live := make([]procKey, 0, len(r.members))
	for k := range r.members {
		live = append(live, k)
	}
	return live
}

func (r *runReaper) after(k procKey) bool {
	s, e := k.start, r.root.start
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
	r.seen[k] = true
	raw, err := unix.SysctlRaw("kern.procargs2", int(k.pid))
	return err == nil && bytes.Contains(raw, []byte(runMarkerEnv+"="+r.marker+"\x00"))
}

// killAll ends every process of the run, repeating until a pass finds none:
// a dying process may have forked just before it was killed.
func (r *runReaper) killAll() {
	for range 50 {
		live := r.scan()
		if len(live) == 0 {
			return
		}
		for _, k := range live {
			_ = syscall.Kill(int(k.pid), syscall.SIGKILL)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// close ends the run's processes and stops following them.
func (r *runReaper) close() {
	r.mu.Lock()
	began := r.root.pid != 0
	r.mu.Unlock()
	if !began {
		return
	}
	r.killAll()
	close(r.stop)
	<-r.done
}
