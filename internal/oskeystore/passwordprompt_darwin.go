//go:build darwin && cgo

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include "keychainscope.h"
#include "zerofree.h"

// The legacy access-list API is the only one that makes the OS ask for the keychain password on every
// read by every process; the warnings of the deprecated calls are silenced for this file alone.

static NSMutableDictionary *kpQuery(const char *service, const char *account, const void *keychain) {
	NSMutableDictionary *query = [@{
		(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
		(__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
	} mutableCopy];
	if (keychain != NULL) query[(__bridge id)kSecMatchSearchList] = @[(__bridge id)(CFTypeRef)keychain];
	return query;
}

// The authorizations whose entries must ask for the keychain password: reading, exporting, changing the
// access list, and the catch-all that authorizes everything.
static CFTypeRef kpGuardedTag(int index) {
	switch (index) {
	case 0: return kSecACLAuthorizationDecrypt;
	case 1: return kSecACLAuthorizationExportClear;
	case 2: return kSecACLAuthorizationExportWrapped;
	case 3: return kSecACLAuthorizationChangeACL;
	case 4: return kSecACLAuthorizationAny;
	}
	return NULL;
}

// Collects, without duplicates, the entries of access that authorize any guarded tag. *hasDecrypt tells
// whether one of them authorizes decrypt. The caller releases the array.
static CFMutableArrayRef kpGuardedEntries(SecAccessRef access, int *hasDecrypt) {
	CFMutableArrayRef all = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
	*hasDecrypt = 0;
	for (int tag = 0; all != NULL && tag < 5; tag++) {
		CFArrayRef entries = SecAccessCopyMatchingACLList(access, kpGuardedTag(tag));
		if (entries == NULL) continue;
		for (CFIndex i = 0; i < CFArrayGetCount(entries); i++) {
			const void *entry = CFArrayGetValueAtIndex(entries, i);
			if (!CFArrayContainsValue(all, CFRangeMake(0, CFArrayGetCount(all)), entry)) CFArrayAppendValue(all, entry);
			if (tag == 0) *hasDecrypt = 1;
		}
		CFRelease(entries);
	}
	return all;
}

// A stored entry's prompt selector comes back byte-swapped: one written with kSecKeychainPromptRequirePassphase
// (0x0001) reads back from the keychain as 0x0100, while an access object not yet stored reads back as written.
#define kpStoredRequirePassphase ((SecKeychainPromptSelector)(kSecKeychainPromptRequirePassphase << 8))

// Reads one entry: whether it asks for the keychain password, whether it trusts any application (a NULL
// list) and whether it lists applications. An entry created with an empty list reads back as an empty array.
// stored says the entry was read from a keychain item, so its selector is in the stored form.
static OSStatus kpEntryState(SecACLRef entry, int stored, int *prompts, int *anyApp, int *listed) {
	CFArrayRef apps = NULL;
	CFStringRef name = NULL;
	SecKeychainPromptSelector selector = 0;
	OSStatus status = SecACLCopyContents(entry, &apps, &name, &selector);
	if (status == errSecSuccess) {
		*prompts = (selector & (stored ? kpStoredRequirePassphase : kSecKeychainPromptRequirePassphase)) != 0;
		*anyApp = apps == NULL;
		*listed = apps != NULL && CFArrayGetCount(apps) > 0;
	}
	if (apps != NULL) CFRelease(apps);
	if (name != NULL) CFRelease(name);
	return status;
}

// Returns an access object that trusts no application and asks for the keychain password for every
// authorization that reads, exports or changes the item or its access list. Every such entry is read back and
// must trust no one and ask for the password, or the call fails before anything is written. Returns NULL,
// with *status set, when any step fails. An empty trusted list is passed on purpose: NULL would trust every
// application. That an empty list means "trust none" for SecAccessCreate is unverified.
static SecAccessRef kpNewAccess(const char *label, OSStatus *status) {
	SecAccessRef access = NULL;
	CFMutableArrayRef guarded = NULL;
	int hasDecrypt = 0;
	CFStringRef description = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
	CFArrayRef noApps = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	if (description == NULL || noApps == NULL) {
		*status = errSecAllocate;
	} else {
		*status = SecAccessCreate(description, noApps, &access);
	}
	if (*status == errSecSuccess) {
		guarded = kpGuardedEntries(access, &hasDecrypt);
		if (guarded == NULL) *status = errSecAllocate;
		else if (!hasDecrypt) *status = errSecInternalComponent;
	}
	for (CFIndex i = 0; guarded != NULL && i < CFArrayGetCount(guarded) && *status == errSecSuccess; i++) {
		SecACLRef entry = (SecACLRef)CFArrayGetValueAtIndex(guarded, i);
		CFArrayRef apps = NULL;
		CFStringRef name = NULL;
		SecKeychainPromptSelector selector = 0;
		*status = SecACLCopyContents(entry, &apps, &name, &selector);
		if (*status == errSecSuccess) {
			*status = SecACLSetContents(entry, noApps, name != NULL ? name : description,
				(SecKeychainPromptSelector)(selector | kSecKeychainPromptRequirePassphase));
		}
		if (apps != NULL) CFRelease(apps);
		if (name != NULL) CFRelease(name);
		int prompts = 0, anyApp = 1, listed = 0;
		if (*status == errSecSuccess) *status = kpEntryState(entry, 0, &prompts, &anyApp, &listed);
		if (*status == errSecSuccess && (!prompts || anyApp || listed)) *status = errSecInternalComponent;
	}
	if (guarded != NULL) CFRelease(guarded);
	if (description != NULL) CFRelease(description);
	if (noApps != NULL) CFRelease(noApps);
	if (*status != errSecSuccess && access != NULL) {
		CFRelease(access);
		access = NULL;
	}
	return access;
}

// Adds the item with the password-on-read access. It never overwrites: an existing item returns
// errSecDuplicateItem, because a delete followed by a failed add would lose the value, and an update would
// keep the access list the item was created with. Callers that replace an item stage it first (Reown).
static int kpSet(const char *service, const char *account, const char *label, const void *keychain, const void *input, int inputLen) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		SecAccessRef access = kpNewAccess(label, &status);
		if (access == NULL) {
			CFRelease(scope);
			return (int)status;
		}
		NSData *data = [NSData dataWithBytesNoCopy:(void *)input length:(NSUInteger)inputLen freeWhenDone:NO];
		NSMutableDictionary *add = kpQuery(service, account, NULL);
		add[(__bridge id)kSecValueData] = data;
		add[(__bridge id)kSecAttrLabel] = [NSString stringWithUTF8String:label];
		add[(__bridge id)kSecAttrSynchronizable] = @NO;
		add[(__bridge id)kSecAttrAccess] = (__bridge id)access;
		add[(__bridge id)kSecUseKeychain] = (__bridge id)(CFTypeRef)scope;
		status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		CFRelease(access);
		CFRelease(scope);
		return (int)status;
	}
}

// Unverified: that SessionGetInfo and sessionHasGraphicAccess are the supported, non-deprecated way to ask; a failure reads as no GUI.
static int kpGraphicSession(void) {
	SecuritySessionId session = 0;
	SessionAttributeBits attributes = 0;
	if (SessionGetInfo(callerSecuritySession, &session, &attributes) != errSecSuccess) return 0;
	return (attributes & sessionHasGraphicAccess) != 0;
}

// Counts the ACL entries that authorize a guarded tag: all of them, those that ask for the keychain password,
// those that trust any application, and those that list applications. entries is 0 when none authorizes decrypt.
// Reads the item reference only, never its value; that returning the reference shows no prompt is unverified.
static int kpInspect(const char *service, const char *account, const void *keychain, int *entries, int *prompting, int *anyApp, int *listed) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		NSMutableDictionary *query = kpQuery(service, account, scope);
		query[(__bridge id)kSecReturnRef] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
		query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		CFRelease(scope);
		if (status != errSecSuccess) return (int)status;
		if (result == NULL || CFGetTypeID(result) != SecKeychainItemGetTypeID()) {
			if (result != NULL) CFRelease(result);
			return (int)errSecDecode;
		}
		SecAccessRef access = NULL;
		status = SecKeychainItemCopyAccess((SecKeychainItemRef)result, &access);
		CFRelease(result);
		if (status != errSecSuccess) return (int)status;
		int hasDecrypt = 0;
		CFMutableArrayRef guarded = kpGuardedEntries(access, &hasDecrypt);
		if (guarded == NULL) status = errSecAllocate;
		for (CFIndex i = 0; guarded != NULL && i < CFArrayGetCount(guarded) && status == errSecSuccess; i++) {
			int prompts = 0, any = 0, list = 0;
			status = kpEntryState((SecACLRef)CFArrayGetValueAtIndex(guarded, i), 1, &prompts, &any, &list);
			if (status == errSecSuccess) {
				(*entries)++;
				if (prompts) (*prompting)++;
				if (any) (*anyApp)++;
				if (list) (*listed)++;
			}
		}
		if (!hasDecrypt) *entries = 0;
		if (guarded != NULL) CFRelease(guarded);
		CFRelease(access);
		return (int)status;
	}
}
*/
import "C"

import (
	"context"
	"fmt"
	"unsafe"
)

var errNoGUISession = fmt.Errorf("%w: no GUI session: the vault identity needs the login password, which cannot be asked over SSH; %s", ErrDenied, VaultIdentitySSHAdvice)

// passwordPromptKeychain is the login keychain with one difference: items it creates carry an access
// list that makes the OS ask for the keychain password on every read, including the creator's.
// Read, delete and list are the login keychain's own. Set never overwrites an item (ErrExists).
type passwordPromptKeychain struct {
	loginKeychain
	// graphic reports whether the session can show the password dialog; nil asks the OS.
	graphic func() bool
}

func platformPasswordPrompt() (Store, error) { return &passwordPromptKeychain{}, nil }

func sessionHasGUI() bool { return C.kpGraphicSession() != 0 }

// needsGUI fails a read before the keychain is asked, since the password dialog cannot be shown; Set and Delete need none.
func (s *passwordPromptKeychain) needsGUI() error {
	has := s.graphic
	if has == nil {
		has = sessionHasGUI
	}
	if has() {
		return nil
	}
	return errNoGUISession
}

func (s *passwordPromptKeychain) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := s.needsGUI(); err != nil {
		return nil, err
	}
	return s.loginKeychain.Get(ctx, service, account)
}

func (s *passwordPromptKeychain) Set(ctx context.Context, service, account string, value []byte) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	_, err := boundedOwning(ctx, value, func(value []byte) (struct{}, error) {
		svc, acct, label := C.CString(service), C.CString(account), C.CString(keychainLabel(service, account))
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		defer C.free(unsafe.Pointer(label))
		buf := C.CBytes(value)
		defer C.klFree(buf, C.int(len(value)))
		return withDialogs(ctx, func() (struct{}, error) {
			return struct{}{}, osStatusError("write", int(C.kpSet(svc, acct, label, s.keychain, buf, C.int(len(value)))))
		})
	}, func(struct{}) {})
	return err
}

// Protection reads the access list of the item without reading its value, with keychain dialogs off.
func (s *passwordPromptKeychain) Protection(ctx context.Context, service, account string) (Protection, error) {
	if err := checkNames(service, account); err != nil {
		return ProtectionUnknown, err
	}
	return bounded(ctx, func() (Protection, error) {
		return withoutDialogs(ctx, func() (Protection, error) { return s.inspect(service, account) })
	}, func(Protection) {})
}

func (s *passwordPromptKeychain) inspect(service, account string) (Protection, error) {
	svc, acct := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var entries, prompting, anyApp, listed C.int
	if err := osStatusError("inspect", int(C.kpInspect(svc, acct, s.keychain, &entries, &prompting, &anyApp, &listed))); err != nil {
		return ProtectionUnknown, err
	}
	return classifyProtection(service, int(entries), int(prompting), int(anyApp), int(listed)), nil
}
