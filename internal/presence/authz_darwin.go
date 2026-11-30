//go:build darwin && cgo

package presence

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#cgo CFLAGS: -Wno-deprecated-declarations
#include <Security/Security.h>
#include <Security/AuthSession.h>
#include <CoreFoundation/CoreFoundation.h>
#include <launch.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/codesign.h>
#include <unistd.h>

// klEvaluate evaluates right on a fresh authorization that never leaves this
// process. With interact set, the system may show its dialog in the session of
// this process; prompt is the text above the password field. *authUID receives
// the account that authenticated, or UINT_MAX when none is recorded.
static OSStatus klEvaluate(const char *right, const char *prompt, int interact, unsigned *authUID) {
	*authUID = (unsigned)-1;
	AuthorizationRef ref = NULL;
	OSStatus st = AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, &ref);
	if (st != errAuthorizationSuccess) {
		return st;
	}
	AuthorizationItem item = { right, 0, NULL, 0 };
	AuthorizationRights rights = { 1, &item };
	AuthorizationItem envItem = { kAuthorizationEnvironmentPrompt, strlen(prompt), (void *)prompt, 0 };
	AuthorizationEnvironment env = { 1, &envItem };
	AuthorizationFlags flags = kAuthorizationFlagExtendRights;
	if (interact) {
		flags |= kAuthorizationFlagInteractionAllowed;
	}
	st = AuthorizationCopyRights(ref, &rights, &env, flags, NULL);
	if (st == errAuthorizationSuccess) {
		AuthorizationItemSet *info = NULL;
		if (AuthorizationCopyInfo(ref, kAuthorizationEnvironmentUsername, &info) == errAuthorizationSuccess && info) {
			if (info->count > 0 && info->items[0].value != NULL) {
				char name[256];
				size_t n = info->items[0].valueLength;
				if (n > 0 && n < sizeof name) {
					memcpy(name, info->items[0].value, n);
					name[n] = 0;
					struct passwd *pw = getpwnam(name);
					if (pw != NULL) {
						*authUID = (unsigned)pw->pw_uid;
					}
				}
			}
			AuthorizationFreeItemSet(info);
		}
	}
	AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
	return st;
}

// klPeerSession reports whether the login session of process pid can show
// windows.
static int klPeerSession(int pid, int *graphic) {
	audit_token_t tok;
	if (csops(pid, CS_OPS_AUDITTOKEN, &tok, sizeof tok) != 0) {
		return -1;
	}
	SecuritySessionId sid = 0;
	SessionAttributeBits attrs = 0;
	OSStatus st = SessionGetInfo(audit_token_to_asid(tok), &sid, &attrs);
	if (st != errSessionSuccess) {
		return (int)st;
	}
	*graphic = (attrs & sessionHasGraphicAccess) != 0;
	return 0;
}

// klActivate returns the sockets launchd opened for the named entry of the
// job's Sockets dictionary.
static int klActivate(const char *name, int **fds, size_t *n) {
	return launch_activate_socket(name, fds, n);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"
)

// Status codes of Authorization Services that callers tell apart.
const (
	authzDenied              = -60005
	authzCanceled            = -60006
	authzInteractionRefused  = -60007
	authzNoAuthenticatedUser = ^uint32(0)
)

// Errors of an authorization check.
var (
	// ErrAuthzCancelled means the person closed the dialog or answered wrongly
	// until the system gave up.
	ErrAuthzCancelled = errors.New("presence: the authorization was declined")
	// ErrAuthzNoSession means the right needs a dialog and no login session
	// can show one, as over SSH.
	ErrAuthzNoSession = errors.New("presence: no login session can show the authorization dialog")
)

// Evaluate evaluates right on an authorization created in this process, which
// never leaves it, and returns the user number of the account that
// authenticated and whether the system said so (a right an administrator
// defined with the allow rule authenticates no one). Run as root inside a login
// session, it shows the system's dialog in that session with prompt as its
// text. With interact false it never shows a dialog and reports
// ErrAuthzNoSession when one would be needed.
func Evaluate(right, prompt string, interact bool) (uid uint32, authenticated bool, err error) {
	r, p := C.CString(right), C.CString(prompt)
	defer C.free(unsafe.Pointer(r))
	defer C.free(unsafe.Pointer(p))
	var who C.uint
	i := 0
	if interact {
		i = 1
	}
	st := int(C.klEvaluate(r, p, C.int(i), &who))
	switch st {
	case 0:
		return uint32(who), uint32(who) != authzNoAuthenticatedUser, nil
	case authzCanceled, authzDenied:
		return 0, false, ErrAuthzCancelled
	case authzInteractionRefused:
		return 0, false, ErrAuthzNoSession
	}
	return 0, false, fmt.Errorf("presence: Authorization Services returned %d", st)
}

// SessionHasGraphics reports whether the login session of process pid can show
// windows. A process in an SSH login or a background service cannot.
func SessionHasGraphics(pid int) (bool, error) {
	var g C.int
	if st := C.klPeerSession(C.int(pid), &g); st != 0 {
		return false, fmt.Errorf("presence: the session of process %d could not be read (status %d)", pid, int(st))
	}
	return g != 0, nil
}

// UIDOf returns the user number of a local account.
func UIDOf(account string) (uint32, error) {
	n := C.CString(account)
	defer C.free(unsafe.Pointer(n))
	pw := C.getpwnam(n)
	if pw == nil {
		return 0, fmt.Errorf("presence: no account named %s", account)
	}
	return uint32(pw.pw_uid), nil
}

// LaunchdListener returns the listener launchd opened for the named socket
// of the job's Sockets dictionary.
func LaunchdListener(name string) (net.Listener, error) {
	n := C.CString(name)
	defer C.free(unsafe.Pointer(n))
	var fds *C.int
	var count C.size_t
	if rc := C.klActivate(n, &fds, &count); rc != 0 || count == 0 {
		return nil, fmt.Errorf("presence: launchd gave no socket named %s (status %d)", name, int(rc))
	}
	defer C.free(unsafe.Pointer(fds))
	list := unsafe.Slice(fds, int(count))
	f := os.NewFile(uintptr(list[0]), name)
	defer func() { _ = f.Close() }()
	return net.FileListener(f)
}
