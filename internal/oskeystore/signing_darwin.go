//go:build darwin && cgo

package oskeystore

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include <string.h>

// kind: 0 unsigned, 1 ad hoc, 2 Developer ID, 3 signed by another authority. Returns an OSStatus when the binary cannot be inspected.
static int klSigning(int *kind, char *team, int teamCap) {
	@autoreleasepool {
		SecCodeRef running = NULL;
		OSStatus status = SecCodeCopySelf(kSecCSDefaultFlags, &running);
		if (status != errSecSuccess) return (int)status;
		SecStaticCodeRef code = NULL;
		status = SecCodeCopyStaticCode(running, kSecCSDefaultFlags, &code);
		CFRelease(running);
		if (status != errSecSuccess) return (int)status;
		status = SecStaticCodeCheckValidity(code, kSecCSDefaultFlags, NULL);
		if (status == errSecCSUnsigned) {
			*kind = 0;
			CFRelease(code);
			return 0;
		}
		*kind = 3;
		CFDictionaryRef info = NULL;
		if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) == errSecSuccess && info != NULL) {
			NSDictionary *dict = (__bridge NSDictionary *)info;
			NSNumber *flags = dict[(__bridge id)kSecCodeInfoFlags];
			NSString *teamID = dict[(__bridge id)kSecCodeInfoTeamIdentifier];
			if ([flags isKindOfClass:[NSNumber class]] && ([flags unsignedIntValue] & kSecCodeSignatureAdhoc)) {
				*kind = 1;
			} else {
				SecRequirementRef requirement = NULL;
				if (SecRequirementCreateWithString(CFSTR("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"), kSecCSDefaultFlags, &requirement) == errSecSuccess) {
					if (SecStaticCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess) *kind = 2;
					CFRelease(requirement);
				}
			}
			if ([teamID isKindOfClass:[NSString class]]) strlcpy(team, [teamID UTF8String], (size_t)teamCap);
			CFRelease(info);
		}
		CFRelease(code);
		return 0;
	}
}
*/
import "C"

func codeSigning() Signing {
	var kind C.int
	team := make([]C.char, 64)
	if C.klSigning(&kind, &team[0], C.int(len(team))) != 0 {
		return Signing{Kind: SigningUnknown}
	}
	s := Signing{TeamID: C.GoString(&team[0])}
	switch kind {
	case 0:
		s.Kind = SigningUnsigned
	case 1:
		s.Kind = SigningAdHoc
	case 2:
		s.Kind = SigningDeveloperID
	default:
		s.Kind = SigningOther
	}
	return s
}
