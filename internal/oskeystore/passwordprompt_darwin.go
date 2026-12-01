//go:build darwin && cgo

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>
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

static CFTypeRef kpGuardedTag(int index) {
	switch (index) {
	case 0: return kSecACLAuthorizationDecrypt;
	case 1: return kSecACLAuthorizationExportClear;
	case 2: return kSecACLAuthorizationExportWrapped;
	case 3: return kSecACLAuthorizationChangeACL;
	}
	return NULL;
}

// Returns an access object that trusts no application and, for decrypt, export and ACL changes,
// asks for the keychain password. Returns NULL, with *status set, when any step fails.
// An empty trusted list is passed on purpose: NULL would trust every application.
static SecAccessRef kpNewAccess(const char *label, OSStatus *status) {
	SecAccessRef access = NULL;
	int decryptEntries = 0;
	CFStringRef description = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
	CFArrayRef noApps = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	if (description == NULL || noApps == NULL) {
		*status = errSecAllocate;
	} else {
		*status = SecAccessCreate(description, noApps, &access);
	}
	for (int tag = 0; tag < 4 && *status == errSecSuccess; tag++) {
		CFArrayRef entries = SecAccessCopyMatchingACLList(access, kpGuardedTag(tag));
		if (entries == NULL) continue;
		for (CFIndex i = 0; i < CFArrayGetCount(entries) && *status == errSecSuccess; i++) {
			SecACLRef entry = (SecACLRef)CFArrayGetValueAtIndex(entries, i);
			CFArrayRef apps = NULL;
			CFStringRef name = NULL;
			SecKeychainPromptSelector selector = 0;
			*status = SecACLCopyContents(entry, &apps, &name, &selector);
			if (*status == errSecSuccess) {
				*status = SecACLSetContents(entry, apps != NULL ? apps : noApps, name != NULL ? name : description,
					(SecKeychainPromptSelector)(selector | kSecKeychainPromptRequirePassphase));
				if (*status == errSecSuccess && tag == 0) decryptEntries++;
			}
			if (apps != NULL) CFRelease(apps);
			if (name != NULL) CFRelease(name);
		}
		CFRelease(entries);
	}
	if (*status == errSecSuccess && decryptEntries == 0) *status = errSecInternalComponent;
	if (description != NULL) CFRelease(description);
	if (noApps != NULL) CFRelease(noApps);
	if (*status != errSecSuccess && access != NULL) {
		CFRelease(access);
		access = NULL;
	}
	return access;
}

// Adds the item with the password-on-read access. An existing item is deleted first and added again,
// never updated: an update would keep the access list it was created with.
static int kpSet(const char *service, const char *account, const char *label, const void *keychain, const void *input, int inputLen) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecAccessRef access = kpNewAccess(label, &status);
		if (access == NULL) return (int)status;
		NSData *data = [NSData dataWithBytesNoCopy:(void *)input length:(NSUInteger)inputLen freeWhenDone:NO];
		NSMutableDictionary *add = kpQuery(service, account, NULL);
		add[(__bridge id)kSecValueData] = data;
		add[(__bridge id)kSecAttrLabel] = [NSString stringWithUTF8String:label];
		add[(__bridge id)kSecAttrSynchronizable] = @NO;
		add[(__bridge id)kSecAttrAccess] = (__bridge id)access;
		if (keychain != NULL) add[(__bridge id)kSecUseKeychain] = (__bridge id)(CFTypeRef)keychain;
		status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		if (status == errSecDuplicateItem) {
			status = SecItemDelete((__bridge CFDictionaryRef)kpQuery(service, account, keychain));
			if (status == errSecSuccess || status == errSecItemNotFound) status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		}
		CFRelease(access);
		return (int)status;
	}
}

// Counts the ACL entries that authorize decrypt: all of them, those that ask for the keychain password,
// and those that trust any application. Reads the item reference only, never its value.
static int kpInspect(const char *service, const char *account, const void *keychain, int *entries, int *prompting, int *anyApp) {
	@autoreleasepool {
		NSMutableDictionary *query = kpQuery(service, account, keychain);
		query[(__bridge id)kSecReturnRef] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
		query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		if (status != errSecSuccess) return (int)status;
		if (result == NULL || CFGetTypeID(result) != SecKeychainItemGetTypeID()) {
			if (result != NULL) CFRelease(result);
			return (int)errSecDecode;
		}
		SecAccessRef access = NULL;
		status = SecKeychainItemCopyAccess((SecKeychainItemRef)result, &access);
		CFRelease(result);
		if (status != errSecSuccess) return (int)status;
		CFArrayRef list = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
		for (CFIndex i = 0; list != NULL && i < CFArrayGetCount(list) && status == errSecSuccess; i++) {
			CFArrayRef apps = NULL;
			CFStringRef name = NULL;
			SecKeychainPromptSelector selector = 0;
			status = SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(list, i), &apps, &name, &selector);
			if (status == errSecSuccess) {
				(*entries)++;
				if (selector & kSecKeychainPromptRequirePassphase) (*prompting)++;
				if (apps == NULL) (*anyApp)++;
			}
			if (apps != NULL) CFRelease(apps);
			if (name != NULL) CFRelease(name);
		}
		if (list != NULL) CFRelease(list);
		CFRelease(access);
		return (int)status;
	}
}
*/
import "C"

import (
	"context"
	"unsafe"
)

// passwordPromptKeychain is the login keychain with one difference: items it creates carry an access
// list that makes the OS ask for the keychain password on every read, including the creator's.
// Read, delete and list are the login keychain's own.
type passwordPromptKeychain struct{ loginKeychain }

func platformPasswordPrompt() (Store, error) { return &passwordPromptKeychain{}, nil }

func (s *passwordPromptKeychain) Set(ctx context.Context, service, account string, value []byte) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	_, err := bounded(ctx, func() (struct{}, error) {
		svc, acct, label := C.CString(service), C.CString(account), C.CString(keychainLabel(service, account))
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		defer C.free(unsafe.Pointer(label))
		buf := C.CBytes(value)
		defer C.klFree(buf, C.int(len(value)))
		return struct{}{}, osStatusError("write", int(C.kpSet(svc, acct, label, s.keychain, buf, C.int(len(value)))))
	}, func(struct{}) {})
	return err
}

// Protection reads the access list of the item without reading its value.
func (s *passwordPromptKeychain) Protection(ctx context.Context, service, account string) (Protection, error) {
	if err := checkNames(service, account); err != nil {
		return ProtectionUnknown, err
	}
	return bounded(ctx, func() (Protection, error) {
		svc, acct := C.CString(service), C.CString(account)
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		var entries, prompting, anyApp C.int
		if err := osStatusError("inspect", int(C.kpInspect(svc, acct, s.keychain, &entries, &prompting, &anyApp))); err != nil {
			return ProtectionUnknown, err
		}
		return classifyProtection(service, int(entries), int(prompting), int(anyApp)), nil
	}, func(Protection) {})
}
