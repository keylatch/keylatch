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

// Keychain dialogs are switched on and off for the whole process; this turns them off for one call and
// returns the setting to put back.
static Boolean klDialogsOff(void) {
	Boolean was = TRUE;
	if (SecKeychainGetUserInteractionAllowed(&was) != errSecSuccess) was = TRUE;
	SecKeychainSetUserInteractionAllowed(FALSE);
	return was;
}

static void klDialogsRestore(Boolean was) {
	SecKeychainSetUserInteractionAllowed(was);
}

// keychain is the SecKeychainRef the call is confined to; klScope resolves it before every call.
static NSMutableDictionary *klQuery(const char *service, const char *account, const void *keychain) {
	NSMutableDictionary *query = [@{
		(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
	} mutableCopy];
	if (account != NULL) query[(__bridge id)kSecAttrAccount] = [NSString stringWithUTF8String:account];
	if (keychain != NULL) query[(__bridge id)kSecMatchSearchList] = @[(__bridge id)(CFTypeRef)keychain];
	return query;
}

// output is NULL when the caller only asks whether the item can be read.
// kSecUseAuthenticationUIFail makes a read that would prompt fail with -25308; a file-based keychain refuses a
// reader its access list does not trust with -25293 instead. Both are ErrDenied.
static int klGet(const char *service, const char *account, const void *keychain, int failOnPrompt, void **output, int *outputLen) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		NSMutableDictionary *query = klQuery(service, account, scope);
		query[(__bridge id)kSecReturnData] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
		if (failOnPrompt) query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		if (status == errSecSuccess) {
			if (result == NULL || CFGetTypeID(result) != CFDataGetTypeID()) {
				status = errSecDecode;
			} else if (output != NULL) {
				CFDataRef data = (CFDataRef)result;
				CFIndex length = CFDataGetLength(data);
				*output = malloc(length > 0 ? (size_t)length : 1);
				if (*output == NULL) {
					status = errSecAllocate;
				} else {
					memcpy(*output, CFDataGetBytePtr(data), (size_t)length);
					*outputLen = (int)length;
				}
			}
		}
		if (result != NULL) CFRelease(result);
		CFRelease(scope);
		return (int)status;
	}
}

static int klSet(const char *service, const char *account, const char *label, const void *keychain, const void *input, int inputLen) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		NSData *data = [NSData dataWithBytesNoCopy:(void *)input length:(NSUInteger)inputLen freeWhenDone:NO];
		NSMutableDictionary *add = klQuery(service, account, NULL);
		add[(__bridge id)kSecValueData] = data;
		add[(__bridge id)kSecAttrLabel] = [NSString stringWithUTF8String:label];
		add[(__bridge id)kSecAttrSynchronizable] = @NO;
		add[(__bridge id)kSecUseKeychain] = (__bridge id)(CFTypeRef)scope;
		status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		if (status == errSecDuplicateItem) {
			NSDictionary *match = klQuery(service, account, scope);
			NSDictionary *change = @{(__bridge id)kSecValueData: data};
			status = SecItemUpdate((__bridge CFDictionaryRef)match, (__bridge CFDictionaryRef)change);
		}
		CFRelease(scope);
		return (int)status;
	}
}

static int klDelete(const char *service, const char *account, const void *keychain) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		NSDictionary *match = klQuery(service, account, scope);
		status = SecItemDelete((__bridge CFDictionaryRef)match);
		CFRelease(scope);
		return (int)status;
	}
}

// output holds the accounts, each followed by a NUL byte.
static int klList(const char *service, const void *keychain, void **output, int *outputLen) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) return (int)status;
		NSMutableDictionary *query = klQuery(service, NULL, scope);
		query[(__bridge id)kSecReturnAttributes] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
		query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		if (status == errSecSuccess) {
			NSMutableData *packed = [NSMutableData data];
			if (result != NULL && CFGetTypeID(result) == CFArrayGetTypeID()) {
				for (id entry in (__bridge NSArray *)result) {
					id account = [entry isKindOfClass:[NSDictionary class]] ? entry[(__bridge id)kSecAttrAccount] : nil;
					if (![account isKindOfClass:[NSString class]]) continue;
					const char *utf8 = [account UTF8String];
					[packed appendBytes:utf8 length:strlen(utf8) + 1];
				}
			}
			*output = malloc(packed.length > 0 ? packed.length : 1);
			if (*output == NULL) {
				status = errSecAllocate;
			} else {
				memcpy(*output, packed.bytes, packed.length);
				*outputLen = (int)packed.length;
			}
		}
		if (result != NULL) CFRelease(result);
		CFRelease(scope);
		return (int)status;
	}
}
*/
import "C"

import (
	"context"
	"errors"
	"slices"
	"sync"
	"unsafe"
)

// dialogs guards the process-wide switch for keychain dialogs. A call that must never show one holds it
// exclusively with dialogs off, so it fails instead of waiting on a dialog in the background or over SSH; every
// other keychain call holds it shared, so it never runs while dialogs are off.
var dialogs sync.RWMutex

// withDialogs runs a keychain call that may show a dialog. A call whose ctx ended while it waited is skipped:
// bounded already gave up on it, and a dialog then would answer nobody.
func withDialogs[T any](ctx context.Context, call func() (T, error)) (T, error) {
	dialogs.RLock()
	defer dialogs.RUnlock()
	if err := ctx.Err(); err != nil {
		var none T
		return none, err
	}
	return call()
}

// withoutDialogs runs a keychain call with dialogs off for the process; a call that would ask fails instead.
func withoutDialogs[T any](ctx context.Context, call func() (T, error)) (T, error) {
	dialogs.Lock()
	defer dialogs.Unlock()
	if err := ctx.Err(); err != nil {
		var none T
		return none, err
	}
	defer dialogsOff()()
	return call()
}

// dialogsOff turns keychain dialogs off and returns what puts the previous setting back.
func dialogsOff() func() {
	was := C.klDialogsOff()
	return func() { C.klDialogsRestore(was) }
}

// loginKeychain keeps items in the user's default (login) keychain through SecItem*, never the search list.
// It sets neither the data protection flag nor an access object, so the default access list trusts the
// creating binary. A zero keychain means the default keychain; tests bind one throwaway keychain.
type loginKeychain struct{ keychain unsafe.Pointer }

func platformDefault() (Store, error) { return &loginKeychain{}, nil }

func (*loginKeychain) Name() string { return "macos-keychain" }

func (s *loginKeychain) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := checkNames(service, account); err != nil {
		return nil, err
	}
	return bounded(ctx, func() ([]byte, error) {
		return withDialogs(ctx, func() ([]byte, error) { return s.get(service, account) })
	}, zero)
}

func (s *loginKeychain) get(service, account string) ([]byte, error) {
	svc, acct := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var out unsafe.Pointer
	var n C.int
	status := C.klGet(svc, acct, s.keychain, 0, &out, &n)
	defer C.klFree(out, n)
	if err := osStatusError("read", int(status)); err != nil {
		return nil, err
	}
	return C.GoBytes(out, n), nil
}

// Readable asks with keychain dialogs off, so an item that would prompt is ErrDenied; the value is zeroed inside
// the platform code.
func (s *loginKeychain) Readable(ctx context.Context, service, account string) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	_, err := bounded(ctx, func() (struct{}, error) {
		return withoutDialogs(ctx, func() (struct{}, error) {
			svc, acct := C.CString(service), C.CString(account)
			defer C.free(unsafe.Pointer(svc))
			defer C.free(unsafe.Pointer(acct))
			return struct{}{}, osStatusError("read", int(C.klGet(svc, acct, s.keychain, 1, nil, nil)))
		})
	}, func(struct{}) {})
	return err
}

func (s *loginKeychain) Set(ctx context.Context, service, account string, value []byte) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	if service == ServiceProtectedVaultIdentity {
		return errors.New("oskeystore: the protected vault identity is only created through the password-on-read store")
	}
	_, err := boundedOwning(ctx, value, func(value []byte) (struct{}, error) {
		svc, acct, label := C.CString(service), C.CString(account), C.CString(keychainLabel(service, account))
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		defer C.free(unsafe.Pointer(label))
		buf := C.CBytes(value)
		defer C.klFree(buf, C.int(len(value)))
		return withDialogs(ctx, func() (struct{}, error) {
			return struct{}{}, osStatusError("write", int(C.klSet(svc, acct, label, s.keychain, buf, C.int(len(value)))))
		})
	}, func(struct{}) {})
	return err
}

func (s *loginKeychain) Delete(ctx context.Context, service, account string) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	_, err := bounded(ctx, func() (struct{}, error) {
		svc, acct := C.CString(service), C.CString(account)
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		return withDialogs(ctx, func() (struct{}, error) {
			return struct{}{}, osStatusError("delete", int(C.klDelete(svc, acct, s.keychain)))
		})
	}, func(struct{}) {})
	return err
}

// List reads attributes only, with keychain dialogs off.
func (s *loginKeychain) List(ctx context.Context, service string) ([]string, error) {
	if err := checkNames(service, "-"); err != nil {
		return nil, err
	}
	return bounded(ctx, func() ([]string, error) {
		return withoutDialogs(ctx, func() ([]string, error) { return s.list(service) })
	}, func([]string) {})
}

func (s *loginKeychain) list(service string) ([]string, error) {
	svc := C.CString(service)
	defer C.free(unsafe.Pointer(svc))
	var out unsafe.Pointer
	var n C.int
	status := C.klList(svc, s.keychain, &out, &n)
	defer C.klFree(out, n)
	if int(status) == statusItemNotFound {
		return []string{}, nil
	}
	if err := osStatusError("list", int(status)); err != nil {
		return nil, err
	}
	accounts := packedAccounts(C.GoBytes(out, n))
	slices.Sort(accounts)
	if accounts == nil {
		accounts = []string{}
	}
	return accounts, nil
}
