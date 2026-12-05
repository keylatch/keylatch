//go:build darwin && cgo

package brokerd

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdint.h>
#include <stdlib.h>
#include <xpc/xpc.h>

enum {
	KL_XPC_OK = 0,
	KL_XPC_ABSENT = 1,
	KL_XPC_REFUSED = 2,
	KL_XPC_FAILED = 3,
	KL_XPC_TIMEOUT = 4,
	KL_XPC_UNSUPPORTED = 5,
};

// kl_team_id writes the team identifier this process is signed with into buf
// and returns 0, or returns -1 for a process with no team, such as an ad hoc
// signed or unsigned build.
static int kl_team_id(char *buf, long len) {
	SecCodeRef self = NULL;
	if (SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess) {
		return -1;
	}
	CFDictionaryRef info = NULL;
	OSStatus st = SecCodeCopySigningInformation((SecStaticCodeRef)self, kSecCSSigningInformation, &info);
	CFRelease(self);
	if (st != errSecSuccess || info == NULL) {
		return -1;
	}
	int rc = -1;
	CFStringRef team = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
	if (team != NULL && CFStringGetCString(team, buf, len, kCFStringEncodingUTF8)) {
		rc = 0;
	}
	CFRelease(info);
	return rc;
}

// kl_xpc_open connects to the service with the connection bound to the
// requirement before it is resumed, so the system drops it when the process
// answering is not signed as the extension. A connection is cancelled only
// after it was resumed: cancelling a suspended one is a fault of libxpc.
static int kl_xpc_open(const char *service, const char *requirement, xpc_connection_t *out) {
	xpc_connection_t conn = xpc_connection_create_mach_service(service, NULL, 0);
	if (conn == NULL) {
		return KL_XPC_FAILED;
	}
	xpc_connection_set_event_handler(conn, ^(xpc_object_t event) {
		(void)event;
	});
	int rc = KL_XPC_OK;
	if (__builtin_available(macOS 12.0, *)) {
		if (xpc_connection_set_peer_code_signing_requirement(conn, requirement) != 0) {
			rc = KL_XPC_FAILED;
		}
	} else {
		rc = KL_XPC_UNSUPPORTED;
	}
	xpc_connection_resume(conn);
	if (rc != KL_XPC_OK) {
		xpc_connection_cancel(conn);
		xpc_release(conn);
		return rc;
	}
	*out = conn;
	return KL_XPC_OK;
}

// kl_xpc_descends asks the extension whether the subject process descends from
// the root process. KL_XPC_REFUSED means the lookup found the service and the
// connection was then invalidated: the extension is not running, or the process
// behind the service does not satisfy the requirement. The two cannot be told
// apart from here.
static int kl_xpc_descends(const char *service, const char *requirement,
                           int64_t subjectPID, int64_t subjectVersion,
                           int64_t rootPID, int64_t rootVersion,
                           int64_t *verdict, int timeoutMillis) {
	mach_port_t port = MACH_PORT_NULL;
	if (bootstrap_look_up(bootstrap_port, service, &port) != KERN_SUCCESS) {
		return KL_XPC_ABSENT;
	}
	mach_port_deallocate(mach_task_self(), port);

	xpc_connection_t conn = NULL;
	int opened = kl_xpc_open(service, requirement, &conn);
	if (opened != KL_XPC_OK) {
		return opened;
	}

	xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_int64(request, "version", 1);
	xpc_dictionary_set_int64(request, "subject_pid", subjectPID);
	xpc_dictionary_set_int64(request, "subject_version", subjectVersion);
	xpc_dictionary_set_int64(request, "root_pid", rootPID);
	xpc_dictionary_set_int64(request, "root_version", rootVersion);

	__block int result = KL_XPC_FAILED;
	__block int64_t answer = -1;
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	// The reply block may run after a timeout, so it holds its own reference.
	dispatch_retain(done);
	xpc_connection_send_message_with_reply(conn, request, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^(xpc_object_t reply) {
		if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			answer = xpc_dictionary_get_int64(reply, "verdict");
			result = KL_XPC_OK;
		} else if (reply == XPC_ERROR_CONNECTION_INVALID) {
			result = KL_XPC_REFUSED;
		} else {
			result = KL_XPC_FAILED;
		}
		dispatch_semaphore_signal(done);
		dispatch_release(done);
	});
	long late = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeoutMillis * NSEC_PER_MSEC));
	int rc = late ? KL_XPC_TIMEOUT : result;
	if (!late) {
		*verdict = answer;
	}
	xpc_connection_cancel(conn);
	xpc_release(request);
	xpc_release(conn);
	dispatch_release(done);
	return rc;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"unsafe"
)

// xpcLineage asks the Endpoint Security extension over its Mach service.
type xpcLineage struct {
	service     string
	requirement string
}

// newLineageClient returns the client for the extension a build with the same
// team ID would carry, or nil for a broker that is not signed with a team: the
// extension and the broker are signed by one team, so such a broker has no
// extension to ask.
func newLineageClient() lineageClient {
	team, err := selfTeamID()
	if err != nil {
		slog.Debug("brokerd: no team ID, so no Endpoint Security extension is asked", "error", err)
		return nil
	}
	service, err := endpointSecurityService(team)
	if err != nil {
		return nil
	}
	requirement, err := endpointSecurityRequirement(team)
	if err != nil {
		return nil
	}
	return xpcLineage{service: service, requirement: requirement}
}

func selfTeamID() (string, error) {
	buf := make([]byte, 64)
	if C.kl_team_id((*C.char)(unsafe.Pointer(&buf[0])), C.long(len(buf))) != 0 {
		return "", errors.New("the daemon is not signed with a team")
	}
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), nil
		}
	}
	return "", errors.New("the team ID is too long")
}

func (c xpcLineage) Descends(ctx context.Context, subject, root procRef) (lineageVerdict, error) {
	timeout := lineageTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	if timeout <= 0 {
		return lineageUnknown, context.DeadlineExceeded
	}
	service := C.CString(c.service)
	defer C.free(unsafe.Pointer(service))
	requirement := C.CString(c.requirement)
	defer C.free(unsafe.Pointer(requirement))
	var verdict C.int64_t
	rc := C.kl_xpc_descends(service, requirement,
		C.int64_t(subject.pid), C.int64_t(subject.version),
		C.int64_t(root.pid), C.int64_t(root.version),
		&verdict, C.int(timeout.Milliseconds()))
	switch rc {
	case C.KL_XPC_OK:
		switch lineageVerdict(verdict) {
		case lineageYes, lineageNo, lineageUnknown:
			return lineageVerdict(verdict), nil
		}
		return lineageUnknown, fmt.Errorf("brokerd: the Endpoint Security extension answered %d", int64(verdict))
	case C.KL_XPC_ABSENT:
		return lineageUnknown, errLineageAbsent
	case C.KL_XPC_REFUSED:
		// A refused connection is not proof that the requirement failed.
		return lineageUnknown, errors.New("brokerd: the connection to the Endpoint Security extension was refused; it is not running or does not satisfy its code requirement")
	case C.KL_XPC_TIMEOUT:
		return lineageUnknown, errors.New("brokerd: the Endpoint Security extension did not answer in time")
	case C.KL_XPC_UNSUPPORTED:
		return lineageUnknown, errors.New("brokerd: this macOS cannot bind a connection to a code requirement")
	}
	return lineageUnknown, errors.New("brokerd: the Endpoint Security extension could not be asked")
}
