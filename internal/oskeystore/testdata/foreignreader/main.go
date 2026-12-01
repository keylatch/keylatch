//go:build darwin && cgo

// Command foreignreader reads one generic password from a given keychain file without letting the
// system prompt, and prints the OSStatus. The oskeystore tests run it as a binary the item's access
// list does not trust.
package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>

static int read(const char *path, const char *service, const char *account) {
	@autoreleasepool {
		SecKeychainRef keychain = NULL;
		OSStatus status = SecKeychainOpen(path, &keychain);
		if (status != errSecSuccess) return (int)status;
		NSDictionary *query = @{
			(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
			(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
			(__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
			(__bridge id)kSecMatchSearchList: @[(__bridge id)keychain],
			(__bridge id)kSecReturnData: @YES,
			(__bridge id)kSecUseAuthenticationUI: (__bridge id)kSecUseAuthenticationUIFail,
		};
		CFTypeRef result = NULL;
		status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
		if (result != NULL) CFRelease(result);
		CFRelease(keychain);
		return (int)status;
	}
}
*/
import "C"

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: foreignreader <keychain> <service> <account>")
		os.Exit(2)
	}
	fmt.Println(int(C.read(C.CString(os.Args[1]), C.CString(os.Args[2]), C.CString(os.Args[3]))))
}
