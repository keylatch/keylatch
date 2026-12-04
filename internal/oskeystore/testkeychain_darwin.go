//go:build darwin && cgo && keylatch_mactest

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int klCreateKeychain(const char *path, const char *password, void **keychain) {
	SecKeychainRef created = NULL;
	OSStatus status = SecKeychainCreate(path, (UInt32)strlen(password), password, false, NULL, &created);
	if (status != errSecSuccess) return (int)status;
	SecKeychainSettings settings = {SEC_KEYCHAIN_SETTINGS_VERS1, FALSE, FALSE, INT_MAX};
	status = SecKeychainSetSettings(created, &settings);
	if (status == errSecSuccess) status = SecKeychainUnlock(created, (UInt32)strlen(password), password, TRUE);
	if (status != errSecSuccess) {
		SecKeychainDelete(created);
		CFRelease(created);
		return (int)status;
	}
	*keychain = (void *)created;
	return 0;
}

// Makes every later call of this process fail with errSecInteractionNotAllowed instead of showing a dialog.
static int klDisableUserInteraction(void) {
	return (int)SecKeychainSetUserInteractionAllowed(false);
}

// Unlocks with the password, so this process is never shown an unlock dialog for a keychain another one created.
static int klOpenKeychain(const char *path, const char *password, void **keychain) {
	SecKeychainRef opened = NULL;
	OSStatus status = SecKeychainOpen(path, &opened);
	if (status != errSecSuccess) return (int)status;
	status = SecKeychainUnlock(opened, (UInt32)strlen(password), password, TRUE);
	if (status != errSecSuccess) {
		CFRelease(opened);
		return (int)status;
	}
	*keychain = (void *)opened;
	return 0;
}

static void klReleaseKeychain(void *keychain) {
	CFRelease((CFTypeRef)keychain);
}

static int klDialogsAllowed(void) {
	Boolean allowed = FALSE;
	if (SecKeychainGetUserInteractionAllowed(&allowed) != errSecSuccess) return -1;
	return allowed ? 1 : 0;
}

static int klDeleteKeychain(void *keychain) {
	OSStatus status = SecKeychainDelete((SecKeychainRef)keychain);
	CFRelease((CFTypeRef)keychain);
	return (int)status;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// newTestKeychain returns a store bound to a throwaway keychain file, so tests never touch the login keychain.
// cgo is not allowed in _test.go files, which is why this lives in a regular file; only tests call it.
func newTestKeychain(path string) (*loginKeychain, func(), error) {
	p, pw := C.CString(path), C.CString("keylatch-test")
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(pw))
	var kc unsafe.Pointer
	if status := int(C.klCreateKeychain(p, pw, &kc)); status != 0 {
		return nil, nil, fmt.Errorf("create test keychain: OSStatus %d", status)
	}
	return &loginKeychain{keychain: kc}, func() { C.klDeleteKeychain(kc) }, nil
}

// openTestKeychain returns a store bound to a throwaway keychain file another test process created and deletes.
func openTestKeychain(path string) (*loginKeychain, func(), error) {
	p, pw := C.CString(path), C.CString("keylatch-test")
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(pw))
	var kc unsafe.Pointer
	if status := int(C.klOpenKeychain(p, pw, &kc)); status != 0 {
		return nil, nil, fmt.Errorf("open test keychain: OSStatus %d", status)
	}
	return &loginKeychain{keychain: kc}, func() { C.klReleaseKeychain(kc) }, nil
}

// dialogsAllowed reports whether keychain dialogs are switched on for this process.
func dialogsAllowed() bool { return C.klDialogsAllowed() == 1 }

// promptStoreOn returns the password-on-read store bound to the same throwaway keychain as s. It reports a GUI
// session, so a runner without one still exercises the access list; the tests never read a value through it.
func promptStoreOn(s Store) Store {
	return &passwordPromptKeychain{loginKeychain: *s.(*loginKeychain), graphic: func() bool { return true }}
}

// promptStoreWithoutGUI is promptStoreOn for a session that cannot show a dialog.
func promptStoreWithoutGUI(s Store) Store {
	return &passwordPromptKeychain{loginKeychain: *s.(*loginKeychain), graphic: func() bool { return false }}
}

// disableUserInteraction keeps every keychain call of a test process from waiting on a dialog nobody answers.
func disableUserInteraction() error {
	if status := int(C.klDisableUserInteraction()); status != 0 {
		return fmt.Errorf("disable keychain user interaction: OSStatus %d", status)
	}
	return nil
}
