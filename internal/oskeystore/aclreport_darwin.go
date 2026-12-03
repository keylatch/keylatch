//go:build darwin && cgo && keylatch_mactest

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include "keychainscope.h"

// The authorizations Protection inspects, in the order passwordprompt_darwin.go matches them.
static CFTypeRef klReportTag(int index) {
	switch (index) {
	case 0: return kSecACLAuthorizationDecrypt;
	case 1: return kSecACLAuthorizationExportClear;
	case 2: return kSecACLAuthorizationExportWrapped;
	case 3: return kSecACLAuthorizationChangeACL;
	case 4: return kSecACLAuthorizationAny;
	}
	return NULL;
}

// Describes the access list of an item: one line per entry with its authorizations, the trusted applications
// (any, or each listed path), the prompt selector and description, then which entries each inspected
// authorization matches. It reads the item reference only, never the value. Returns NULL with *outStatus set
// on failure; the caller frees the string.
static char *klACLReport(const char *service, const char *account, const void *keychain, int *outStatus) {
	@autoreleasepool {
		OSStatus status = errSecSuccess;
		SecKeychainRef scope = klScope(keychain, &status);
		if (scope == NULL) {
			*outStatus = (int)status;
			return NULL;
		}
		NSDictionary *query = @{
			(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
			(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
			(__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
			(__bridge id)kSecMatchSearchList: @[(__bridge id)scope],
			(__bridge id)kSecReturnRef: @YES,
			(__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
			(__bridge id)kSecUseAuthenticationUI: (__bridge id)kSecUseAuthenticationUIFail,
		};
		CFTypeRef result = NULL;
		status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		CFRelease(scope);
		if (status == errSecSuccess && (result == NULL || CFGetTypeID(result) != SecKeychainItemGetTypeID())) status = errSecDecode;
		SecAccessRef access = NULL;
		if (status == errSecSuccess) status = SecKeychainItemCopyAccess((SecKeychainItemRef)result, &access);
		if (result != NULL) CFRelease(result);
		CFArrayRef list = NULL;
		if (status == errSecSuccess) status = SecAccessCopyACLList(access, &list);
		if (status != errSecSuccess) {
			if (access != NULL) CFRelease(access);
			*outStatus = (int)status;
			return NULL;
		}
		NSMutableString *out = [NSMutableString string];
		CFIndex count = CFArrayGetCount(list);
		for (CFIndex i = 0; i < count; i++) {
			SecACLRef entry = (SecACLRef)CFArrayGetValueAtIndex(list, i);
			CFArrayRef auths = SecACLCopyAuthorizations(entry);
			NSString *granted = auths != NULL ? [(__bridge NSArray *)auths componentsJoinedByString:@","] : @"(none)";
			CFArrayRef apps = NULL;
			CFStringRef name = NULL;
			SecKeychainPromptSelector selector = 0;
			OSStatus contents = SecACLCopyContents(entry, &apps, &name, &selector);
			NSMutableString *trusted = [NSMutableString string];
			if (contents != errSecSuccess) {
				[trusted appendString:@"unreadable"];
			} else if (apps == NULL) {
				[trusted appendString:@"any"];
			} else {
				[trusted appendFormat:@"%ld", (long)CFArrayGetCount(apps)];
				for (CFIndex a = 0; a < CFArrayGetCount(apps); a++) {
					CFDataRef data = NULL;
					SecTrustedApplicationRef app = (SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, a);
					if (SecTrustedApplicationCopyData(app, &data) == errSecSuccess && data != NULL) {
						// The path ends in a NUL, which would cut the report short at strdup.
						CFIndex length = CFDataGetLength(data);
						const UInt8 *bytes = CFDataGetBytePtr(data);
						while (length > 0 && bytes[length - 1] == 0) length--;
						NSString *path = [[NSString alloc] initWithBytes:bytes length:(NSUInteger)length encoding:NSUTF8StringEncoding];
						[trusted appendFormat:@" [%@]", path != nil ? path : @"?"];
						CFRelease(data);
					} else {
						[trusted appendString:@" [?]"];
					}
				}
			}
			[out appendFormat:@"entry %ld: authorizations=%@ contents=%d apps=%@ selector=0x%x description=%@\n",
				(long)i, granted, (int)contents, trusted, (unsigned)selector, name != NULL ? (__bridge NSString *)name : @"(none)"];
			if (auths != NULL) CFRelease(auths);
			if (apps != NULL) CFRelease(apps);
			if (name != NULL) CFRelease(name);
		}
		for (int tag = 0; tag < 5; tag++) {
			CFArrayRef matched = SecAccessCopyMatchingACLList(access, klReportTag(tag));
			NSMutableString *indices = [NSMutableString string];
			for (CFIndex m = 0; matched != NULL && m < CFArrayGetCount(matched); m++) {
				CFIndex at = CFArrayGetFirstIndexOfValue(list, CFRangeMake(0, count), CFArrayGetValueAtIndex(matched, m));
				[indices appendFormat:@" %ld", (long)at];
			}
			[out appendFormat:@"matches %@:%@\n", (__bridge NSString *)klReportTag(tag), indices.length > 0 ? indices : @" none"];
			if (matched != NULL) CFRelease(matched);
		}
		CFRelease(list);
		CFRelease(access);
		*outStatus = 0;
		return strdup([out UTF8String]);
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// aclReport describes the access list of an item in a store from newTestKeychain or promptStoreOn, so a test
// can show why the item classifies as it does. It never reads the value.
func aclReport(s Store, service, account string) (string, error) {
	var kc unsafe.Pointer
	switch st := s.(type) {
	case *passwordPromptKeychain:
		kc = st.keychain
	case *loginKeychain:
		kc = st.keychain
	}
	if kc == nil {
		return "", errors.New("oskeystore: the access-list report reads throwaway keychains only")
	}
	svc, acct := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var status C.int
	report := C.klACLReport(svc, acct, kc, &status)
	if report == nil {
		return "", osStatusError("inspect", int(status))
	}
	defer C.free(unsafe.Pointer(report))
	return C.GoString(report), nil
}
