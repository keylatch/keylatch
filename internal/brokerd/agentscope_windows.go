//go:build windows

package brokerd

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/keylatch/keylatch/internal/winsec"
	"golang.org/x/sys/windows"

	"github.com/keylatch/keylatch/internal/winpeer"
)

// jobObjectAssignProcess is the one right on a session job the launching user
// gets: enough to put the harness in it, nothing to query, change or end it.
const jobObjectAssignProcess = 0x0001

var (
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procIsProcessInJob = kernel32.NewProc("IsProcessInJob")
	procCreateJobW     = kernel32.NewProc("CreateJobObjectW")
)

// agentJobName is the name of the session's job object. Anyone may create a
// name in the global namespace; the 128-bit random session id makes the name
// unguessable and newAgentJob refuses a name that already exists.
func agentJobName(id string) string { return `Global\keylatch-agent-` + id }

// agentJobSDDL makes the service the owner, so no implicit owner right reaches
// the user or an elevated administrator token, and grants the service and SYSTEM
// full control and the launching user only the right to assign a process. A job
// takes its creator's integrity level, System for the service, and assigning a
// process is a write the label would refuse a user's medium process, so the
// job is labelled medium: a process below that still cannot assign.
func agentJobSDDL(serviceSID, userSID string) string {
	return fmt.Sprintf("O:%s"+"D:P(A;;GA;;;SY)(A;;GA;;;%s)(A;;0x%x;;;%s)"+"S:(ML;;NW;;;ME)", serviceSID, serviceSID, jobObjectAssignProcess, userSID)
}

// newAgentJob creates the named job object of one session. No breakaway flag is
// set, so a process in the job cannot start a child outside it, and closing the
// last handle ends every process in it.
func newAgentJob(name, userSID string) (windows.Handle, error) {
	service, err := winpeer.Self()
	if err != nil {
		return 0, fmt.Errorf("brokerd: read the service account: %w", err)
	}
	sd, err := winsec.SecurityDescriptorFromString(agentJobSDDL(service, userSID))
	if err != nil {
		return 0, fmt.Errorf("brokerd: build the job object's access list: %w", err)
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	// The wrapper in x/sys drops ERROR_ALREADY_EXISTS when it still returns a
	// handle, and that handle would be someone else's object.
	r, _, callErr := procCreateJobW.Call(uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(n)))
	job := windows.Handle(r)
	switch {
	case job == 0:
		return 0, fmt.Errorf("brokerd: create the job object: %w", callErr)
	case callErr == windows.ERROR_ALREADY_EXISTS:
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("brokerd: the job object %s already exists", name)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { //nolint:gosec // documented Win32 struct pointer
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("brokerd: configure the job object: %w", err)
	}
	return job, nil
}

// IsProcessInJob reports whether the process is in the job, a job nested in it
// included. The process handle needs PROCESS_QUERY_LIMITED_INFORMATION and the
// job handle JOB_OBJECT_QUERY.
func IsProcessInJob(process, job windows.Handle) (bool, error) {
	var in int32
	r, _, err := procIsProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&in)))
	if r == 0 {
		return false, err
	}
	return in != 0, nil
}

// jobProcessIDs lists the pids of the processes in job and in the jobs nested
// in it. The broker created the job, so it may query it, whether or not it may
// open the processes in it. The reply is two ULONG counts and then the pids as
// ULONG_PTRs.
func jobProcessIDs(job windows.Handle) ([]uint32, error) {
	ptr := int(unsafe.Sizeof(uintptr(0)))
	slots := 64
	for range 8 {
		size := jobListHeader + slots*ptr
		buf := make([]byte, size)
		err := windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&buf[0])), uint32(size), nil) //nolint:gosec // G115: size is small
		if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
			return nil, err
		}
		ids, assigned, complete := parseJobProcessIDs(buf, ptr)
		if err == nil && complete {
			return ids, nil
		}
		slots = int(assigned) + 16
	}
	return nil, errors.New("brokerd: the job's process list kept growing")
}
