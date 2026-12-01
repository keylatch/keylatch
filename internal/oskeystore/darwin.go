//go:build darwin && cgo

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>

// keychain is NULL for the user's default search list, or one SecKeychainRef to confine the call to.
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
static int klGet(const char *service, const char *account, const void *keychain, int failOnPrompt, void **output, int *outputLen) {
	@autoreleasepool {
		NSMutableDictionary *query = klQuery(service, account, keychain);
		query[(__bridge id)kSecReturnData] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
		if (failOnPrompt) query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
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
		return (int)status;
	}
}

static int klSet(const char *service, const char *account, const char *label, const void *keychain, const void *input, int inputLen) {
	@autoreleasepool {
		NSData *data = [NSData dataWithBytesNoCopy:(void *)input length:(NSUInteger)inputLen freeWhenDone:NO];
		NSMutableDictionary *add = klQuery(service, account, NULL);
		add[(__bridge id)kSecValueData] = data;
		add[(__bridge id)kSecAttrLabel] = [NSString stringWithUTF8String:label];
		add[(__bridge id)kSecAttrSynchronizable] = @NO;
		if (keychain != NULL) add[(__bridge id)kSecUseKeychain] = (__bridge id)(CFTypeRef)keychain;
		OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add, NULL);
		if (status == errSecDuplicateItem) {
			NSDictionary *match = klQuery(service, account, keychain);
			NSDictionary *change = @{(__bridge id)kSecValueData: data};
			status = SecItemUpdate((__bridge CFDictionaryRef)match, (__bridge CFDictionaryRef)change);
		}
		return (int)status;
	}
}

static int klDelete(const char *service, const char *account, const void *keychain) {
	@autoreleasepool {
		NSDictionary *match = klQuery(service, account, keychain);
		return (int)SecItemDelete((__bridge CFDictionaryRef)match);
	}
}

// output holds the accounts, each followed by a NUL byte.
static int klList(const char *service, const void *keychain, void **output, int *outputLen) {
	@autoreleasepool {
		NSMutableDictionary *query = klQuery(service, NULL, keychain);
		query[(__bridge id)kSecReturnAttributes] = @YES;
		query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
		query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
		CFTypeRef result = NULL;
		OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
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
		return (int)status;
	}
}

static void klFree(void *data, int length) {
	if (data == NULL) return;
	volatile unsigned char *bytes = (volatile unsigned char *)data;
	for (int i = 0; i < length; i++) bytes[i] = 0;
	free(data);
}
*/
import "C"

import (
	"context"
	"slices"
	"unsafe"
)

// loginKeychain keeps items in the user's login keychain through SecItem*. It sets neither the
// data protection flag nor an access object, so the default access list trusts the creating binary.
// A zero keychain means the default search list; tests bind one throwaway keychain.
type loginKeychain struct{ keychain unsafe.Pointer }

func platformDefault() (Store, error) { return &loginKeychain{}, nil }

func (*loginKeychain) Name() string { return "macos-keychain" }

func (s *loginKeychain) Get(ctx context.Context, service, account string) ([]byte, error) {
	if err := checkNames(service, account); err != nil {
		return nil, err
	}
	return bounded(ctx, func() ([]byte, error) { return s.get(service, account) }, zero)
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

// Readable asks without letting the system show a prompt; the value is zeroed inside the platform code.
func (s *loginKeychain) Readable(ctx context.Context, service, account string) error {
	if err := checkNames(service, account); err != nil {
		return err
	}
	_, err := bounded(ctx, func() (struct{}, error) {
		svc, acct := C.CString(service), C.CString(account)
		defer C.free(unsafe.Pointer(svc))
		defer C.free(unsafe.Pointer(acct))
		return struct{}{}, osStatusError("read", int(C.klGet(svc, acct, s.keychain, 1, nil, nil)))
	}, func(struct{}) {})
	return err
}

func (s *loginKeychain) Set(ctx context.Context, service, account string, value []byte) error {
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
		return struct{}{}, osStatusError("write", int(C.klSet(svc, acct, label, s.keychain, buf, C.int(len(value)))))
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
		return struct{}{}, osStatusError("delete", int(C.klDelete(svc, acct, s.keychain)))
	}, func(struct{}) {})
	return err
}

// List reads attributes only and never lets the system prompt.
func (s *loginKeychain) List(ctx context.Context, service string) ([]string, error) {
	if err := checkNames(service, "-"); err != nil {
		return nil, err
	}
	return bounded(ctx, func() ([]string, error) {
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
	}, func([]string) {})
}
