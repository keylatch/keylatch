//go:build darwin && cgo

// Command foreignreader acts on one generic password in a given keychain file as a binary the item's
// access list does not trust, without letting the system prompt, and prints the OSStatus. The oskeystore
// tests run it to read, delete, add or re-open the access list of an item.
package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <string.h>

static NSMutableDictionary *query(SecKeychainRef keychain, const char *service, const char *account) {
	return [@{
		(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
		(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
		(__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
		(__bridge id)kSecMatchSearchList: @[(__bridge id)keychain],
		(__bridge id)kSecUseAuthenticationUI: (__bridge id)kSecUseAuthenticationUIFail,
	} mutableCopy];
}

static int readValue(SecKeychainRef keychain, const char *service, const char *account) {
	NSMutableDictionary *q = query(keychain, service, account);
	q[(__bridge id)kSecReturnData] = @YES;
	CFTypeRef result = NULL;
	OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
	if (result != NULL) CFRelease(result);
	return (int)status;
}

static int deleteItem(SecKeychainRef keychain, const char *service, const char *account) {
	return (int)SecItemDelete((__bridge CFDictionaryRef)query(keychain, service, account));
}

// Adds an item with the default access list, as any other program would.
static int addItem(SecKeychainRef keychain, const char *service, const char *account) {
	NSMutableDictionary *q = query(keychain, service, account);
	[q removeObjectForKey:(__bridge id)kSecMatchSearchList];
	[q removeObjectForKey:(__bridge id)kSecUseAuthenticationUI];
	q[(__bridge id)kSecValueData] = [@"planted" dataUsingEncoding:NSUTF8StringEncoding];
	q[(__bridge id)kSecUseKeychain] = (__bridge id)keychain;
	return (int)SecItemAdd((__bridge CFDictionaryRef)q, NULL);
}

// Replaces the access list with one that trusts every application.
static int openAccess(SecKeychainRef keychain, const char *service, const char *account) {
	NSMutableDictionary *q = query(keychain, service, account);
	q[(__bridge id)kSecReturnRef] = @YES;
	CFTypeRef item = NULL;
	OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)q, &item);
	if (status != errSecSuccess) return (int)status;
	SecAccessRef access = NULL;
	status = SecAccessCreate(CFSTR("foreign"), NULL, &access);
	if (status == errSecSuccess) status = SecKeychainItemSetAccess((SecKeychainItemRef)item, access);
	if (access != NULL) CFRelease(access);
	CFRelease(item);
	return (int)status;
}

// Legacy access-list prompts ignore kSecUseAuthenticationUIFail; this switch makes them fail with errSecInteractionNotAllowed.
static int run(const char *mode, const char *path, const char *service, const char *account) {
	@autoreleasepool {
		SecKeychainSetUserInteractionAllowed(false);
		SecKeychainRef keychain = NULL;
		OSStatus status = SecKeychainOpen(path, &keychain);
		if (status != errSecSuccess) return (int)status;
		int result = -1;
		if (strcmp(mode, "read") == 0) result = readValue(keychain, service, account);
		else if (strcmp(mode, "delete") == 0) result = deleteItem(keychain, service, account);
		else if (strcmp(mode, "add") == 0) result = addItem(keychain, service, account);
		else if (strcmp(mode, "open-access") == 0) result = openAccess(keychain, service, account);
		CFRelease(keychain);
		return result;
	}
}
*/
import "C"

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: foreignreader read|delete|add|open-access <keychain> <service> <account>")
		os.Exit(2)
	}
	fmt.Println(int(C.run(C.CString(os.Args[1]), C.CString(os.Args[2]), C.CString(os.Args[3]), C.CString(os.Args[4]))))
}
