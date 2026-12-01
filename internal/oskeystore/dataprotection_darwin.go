//go:build darwin && cgo

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security -framework LocalAuthentication
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdlib.h>
#include <string.h>

// operation 0 reads, 1 deletes. The LAContext lets an item with a user-presence access control
// ask for Touch ID or the account password; the timer ends a prompt nobody answers.
static int klDataProtection(int operation, const char *service, const char *account, void **output, int *outputLen) {
	@autoreleasepool {
		LAContext *authentication = [[LAContext alloc] init];
		authentication.localizedReason = @"Move the Keylatch vault identity to the login keychain";
		dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
		dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 60 * NSEC_PER_SEC), DISPATCH_TIME_FOREVER, 0);
		dispatch_source_set_event_handler(timer, ^{ [authentication invalidate]; });
		dispatch_resume(timer);
		NSMutableDictionary *query = [@{
			(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
			(__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
			(__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
			(__bridge id)kSecUseDataProtectionKeychain: @YES,
			(__bridge id)kSecUseAuthenticationContext: authentication
		} mutableCopy];
		OSStatus status;
		if (operation == 0) {
			query[(__bridge id)kSecReturnData] = @YES;
			query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
			CFTypeRef result = NULL;
			status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
			if (status == errSecSuccess) {
				if (result == NULL || CFGetTypeID(result) != CFDataGetTypeID()) {
					status = errSecDecode;
				} else {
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
		} else {
			status = SecItemDelete((__bridge CFDictionaryRef)query);
		}
		dispatch_source_cancel(timer);
		[authentication invalidate];
		return (int)status;
	}
}

static void klDataProtectionFree(void *data, int length) {
	if (data == NULL) return;
	volatile unsigned char *bytes = (volatile unsigned char *)data;
	for (int i = 0; i < length; i++) bytes[i] = 0;
	free(data);
}
*/
import "C"

import (
	"context"
	"unsafe"
)

// dataProtectionStore reads and deletes items an earlier release kept in the data protection
// keychain. Builds without the keychain entitlement get errSecMissingEntitlement, which reads as absent.
type dataProtectionStore struct{ absentStore }

func (dataProtectionStore) Name() string { return "macos-data-protection" }

func (dataProtectionStore) call(operation int, service, account string) ([]byte, error) {
	if err := checkNames(service, account); err != nil {
		return nil, err
	}
	svc, acct := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(acct))
	var out unsafe.Pointer
	var n C.int
	status := int(C.klDataProtection(C.int(operation), svc, acct, &out, &n))
	defer C.klDataProtectionFree(out, n)
	if status == statusMissingEntitlement {
		return nil, ErrNotFound
	}
	if err := osStatusError("data protection read", status); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, nil
	}
	return C.GoBytes(out, n), nil
}

func (s dataProtectionStore) Get(ctx context.Context, service, account string) ([]byte, error) {
	return bounded(ctx, func() ([]byte, error) { return s.call(0, service, account) }, zero)
}

func (s dataProtectionStore) Delete(ctx context.Context, service, account string) error {
	_, err := bounded(ctx, func() ([]byte, error) { return s.call(1, service, account) }, zero)
	return err
}

func dataProtectionLegacy() Store { return dataProtectionStore{} }
