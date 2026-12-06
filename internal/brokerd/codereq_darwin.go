//go:build darwin && cgo

package brokerd

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>

// kl_guest finds the running code an audit token names. It returns 0 and a
// retained SecCodeRef, or an OSStatus. The token names one process
// incarnation, so a reused process id cannot stand in.
static int kl_guest(const unsigned char *token, long tokenLen, SecCodeRef *guest) {
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, token, tokenLen);
	if (data == NULL) {
		return -1;
	}
	const void *keys[1];
	const void *values[1];
	keys[0] = kSecGuestAttributeAudit;
	values[0] = data;
	CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (attrs == NULL) {
		CFRelease(data);
		return -1;
	}
	OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, guest);
	CFRelease(attrs);
	CFRelease(data);
	return (int)st;
}

// kl_check_requirement asks the Security framework whether the running code
// named by an audit token satisfies a code requirement. It returns 0 when it
// does. A positive result is an OSStatus of a failed step, a negative one a
// local failure; *step says which step failed.
static int kl_check_requirement(const unsigned char *token, long tokenLen, const char *requirement, int *step) {
	SecCodeRef guest = NULL;
	SecRequirementRef req = NULL;
	int result = 0;

	int st = kl_guest(token, tokenLen, &guest);
	if (st != 0) {
		*step = 1;
		return st;
	}
	CFStringRef text = CFStringCreateWithCString(kCFAllocatorDefault, requirement, kCFStringEncodingUTF8);
	if (text == NULL) {
		CFRelease(guest);
		*step = 0;
		return -1;
	}
	OSStatus rs = SecRequirementCreateWithString(text, kSecCSDefaultFlags, &req);
	CFRelease(text);
	if (rs != errSecSuccess) {
		CFRelease(guest);
		*step = 2;
		return (int)rs;
	}
	rs = SecCodeCheckValidity(guest, kSecCSDefaultFlags, req);
	if (rs != errSecSuccess) {
		*step = 3;
		result = (int)rs;
	}
	CFRelease(req);
	CFRelease(guest);
	return result;
}

// kl_guest_path writes the path of the executable an audit token names into
// buf, and returns 0, or an OSStatus or -1.
static int kl_guest_path(const unsigned char *token, long tokenLen, char *buf, long bufLen) {
	SecCodeRef guest = NULL;
	int st = kl_guest(token, tokenLen, &guest);
	if (st != 0) {
		return st;
	}
	CFURLRef url = NULL;
	OSStatus rs = SecCodeCopyPath((SecStaticCodeRef)guest, kSecCSDefaultFlags, &url);
	CFRelease(guest);
	if (rs != errSecSuccess) {
		return (int)rs;
	}
	Boolean ok = CFURLGetFileSystemRepresentation(url, true, (UInt8 *)buf, (CFIndex)bufLen);
	CFRelease(url);
	return ok ? 0 : -1;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

var codeCheckSteps = [...]string{"allocate", "find the running code of the audit token", "read the requirement", "check the running code against the requirement"}

// checkCodeRequirement reports whether the process the audit token names, as
// it runs now, satisfies the code requirement. The Security framework looks
// the process up by its audit token and judges the code that is running, not
// the file at its path.
func checkCodeRequirement(audit []byte, requirement string) error {
	if len(audit) != 32 {
		return errors.New("the audit token is not 32 bytes")
	}
	req := C.CString(requirement)
	defer C.free(unsafe.Pointer(req))
	var step C.int
	rc := C.kl_check_requirement((*C.uchar)(unsafe.Pointer(&audit[0])), C.long(len(audit)), req, &step)
	if rc == 0 {
		return nil
	}
	what := codeCheckSteps[0]
	if s := int(step); s >= 0 && s < len(codeCheckSteps) {
		what = codeCheckSteps[s]
	}
	return fmt.Errorf("%s: status %d", what, int(rc))
}

// executableOfAudit returns the path of the executable the audit token names,
// for a daemon the kernel does not tell where another account's process was
// started from.
func executableOfAudit(audit []byte) (string, error) {
	if len(audit) != 32 {
		return "", errors.New("the audit token is not 32 bytes")
	}
	buf := make([]byte, 4096)
	rc := C.kl_guest_path((*C.uchar)(unsafe.Pointer(&audit[0])), C.long(len(audit)), (*C.char)(unsafe.Pointer(&buf[0])), C.long(len(buf)))
	if rc != 0 {
		return "", fmt.Errorf("find the executable of the audit token: status %d", int(rc))
	}
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), nil
		}
	}
	return "", errors.New("the path of the executable is too long")
}
