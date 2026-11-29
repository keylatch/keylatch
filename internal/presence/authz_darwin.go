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

#define KL_FORM_LEN 32

// klCreate makes a fresh authorization with no rights and writes its
// externalized form.
static OSStatus klCreate(AuthorizationRef *ref, unsigned char *form) {
	OSStatus st = AuthorizationCreate(NULL, NULL, kAuthorizationFlagDefaults, ref);
	if (st != errAuthorizationSuccess) {
		return st;
	}
	AuthorizationExternalForm ext;
	st = AuthorizationMakeExternalForm(*ref, &ext);
	if (st != errAuthorizationSuccess) {
		AuthorizationFree(*ref, kAuthorizationFlagDefaults);
		return st;
	}
	memcpy(form, ext.bytes, KL_FORM_LEN);
	return errAuthorizationSuccess;
}

static void klRelease(AuthorizationRef ref) {
	AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
}

// klCopyRights evaluates right on an authorization another process created.
// With interact set, the system may show its dialog in the session that
// created the authorization; prompt is the text above the password field.
// *authUID receives the account that authenticated, or UINT_MAX when none
// is recorded.
static OSStatus klCopyRights(const unsigned char *form, const char *right, const char *prompt, int interact, unsigned *authUID) {
	*authUID = (unsigned)-1;
	AuthorizationExternalForm ext;
	memcpy(ext.bytes, form, KL_FORM_LEN);
	AuthorizationRef ref = NULL;
	OSStatus st = AuthorizationCreateFromExternalForm(&ext, &ref);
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

// Authorization is a fresh macOS authorization that holds no rights. Its
// externalized form goes to the broker with a request; the dialog appears in
// the session of the process that created it. It must stay alive until the
// broker has answered.
type Authorization struct {
	ref  C.AuthorizationRef
	form [C.KL_FORM_LEN]byte
}

// NewAuthorization creates an authorization for one request.
func NewAuthorization() (*Authorization, error) {
	a := &Authorization{}
	if st := C.klCreate(&a.ref, (*C.uchar)(unsafe.Pointer(&a.form[0]))); st != 0 {
		return nil, fmt.Errorf("%w: Authorization Services returned %d", ErrUnavailable, int(st))
	}
	return a, nil
}

// Form returns the externalized form to send to the broker. The caller must
// not keep it past Free.
func (a *Authorization) Form() []byte { return a.form[:] }

// Free destroys the authorization and clears its form.
func (a *Authorization) Free() {
	if a.ref != nil {
		C.klRelease(a.ref)
		a.ref = nil
	}
	clear(a.form[:])
}

// AuthorizationFormLen is the length of an externalized authorization.
const AuthorizationFormLen = C.KL_FORM_LEN

// CopyRights evaluates right on the authorization whose externalized form is
// form, as the process that calls it. It returns the user number of the
// account that authenticated, and false when the right granted without
// authenticating anyone (a right an administrator defined with the allow
// rule). With interact false it never shows a dialog and reports
// ErrAuthzNoSession when one would be needed.
func CopyRights(form []byte, right, prompt string, interact bool) (uid uint32, authenticated bool, err error) {
	if len(form) != C.KL_FORM_LEN {
		return 0, false, errors.New("presence: the authorization is not in a known format")
	}
	r, p := C.CString(right), C.CString(prompt)
	defer C.free(unsafe.Pointer(r))
	defer C.free(unsafe.Pointer(p))
	var who C.uint
	i := 0
	if interact {
		i = 1
	}
	st := int(C.klCopyRights((*C.uchar)(unsafe.Pointer(&form[0])), r, p, C.int(i), &who))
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
	defer f.Close()
	return net.FileListener(f)
}
