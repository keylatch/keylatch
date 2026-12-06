// The part of the system extension activation that needs Objective-C: the
// requests, and the delegates that hear what the system answers. sysext.rs
// links it only in a build that embeds the extension, and reads the result as
// a set of facts.
//
// Facts, shared with sysext.rs:
//   1  an extension of this identifier is known to the system
//   2  it is enabled
//   4  it waits for the person to approve it in System Settings
//   8  it is being removed
//   16 it will finish after a restart
//   32 the last request failed
//   64 no answer has arrived yet
//   128 the app is not in /Applications, where the system installs extensions from
//
// A failure stays until the next activation request.

#import <Foundation/Foundation.h>
#import <SystemExtensions/SystemExtensions.h>
#include <stdatomic.h>
#include <time.h>

enum {
	KLFactPresent = 1,
	KLFactEnabled = 2,
	KLFactAwaitingApproval = 4,
	KLFactRemoving = 8,
	KLFactRestart = 16,
	KLFactFailed = 32,
	KLFactNoAnswer = 64,
	KLFactWrongLocation = 128,
};

static _Atomic unsigned int gFacts = KLFactNoAnswer;
// Set while an activation is in flight: its answers are the truth, and a
// properties answer must not overwrite them.
static _Atomic bool gActivating = false;
// When the activation in flight began, in seconds of the monotonic clock. A
// request the system never answers is dropped after kActivationTimeout, so the
// next activate can go out without restarting the app.
static _Atomic uint64_t gActivatingSince = 0;
static const uint64_t kActivationTimeout = 300;

static uint64_t nowSeconds(void) {
	return clock_gettime_nsec_np(CLOCK_MONOTONIC) / NSEC_PER_SEC;
}

static bool activationInFlight(void) {
	if (!atomic_load(&gActivating)) {
		return false;
	}
	return nowSeconds() - atomic_load(&gActivatingSince) < kActivationTimeout;
}

@interface KLActivationDelegate : NSObject <OSSystemExtensionRequestDelegate>
@end

@implementation KLActivationDelegate

- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)extension {
	return OSSystemExtensionReplacementActionReplace;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
	atomic_store(&gFacts, KLFactPresent | KLFactAwaitingApproval);
}

- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
	atomic_store(&gActivating, false);
	if (result == OSSystemExtensionRequestWillCompleteAfterReboot) {
		atomic_store(&gFacts, KLFactPresent | KLFactRestart);
		return;
	}
	atomic_store(&gFacts, KLFactPresent | KLFactEnabled);
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
	atomic_store(&gActivating, false);
	if ([error.domain isEqualToString:OSSystemExtensionErrorDomain] &&
	    error.code == OSSystemExtensionErrorUnsupportedParentBundleLocation) {
		atomic_store(&gFacts, KLFactFailed | KLFactWrongLocation);
		return;
	}
	atomic_store(&gFacts, KLFactFailed);
}

@end

@interface KLQueryDelegate : NSObject <OSSystemExtensionRequestDelegate>
@end

@implementation KLQueryDelegate

- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)extension {
	return OSSystemExtensionReplacementActionCancel;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
}

- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
	if (activationInFlight() || (atomic_load(&gFacts) & KLFactFailed)) {
		return;
	}
	atomic_store(&gFacts, KLFactFailed);
}

- (void)request:(OSSystemExtensionRequest *)request foundProperties:(NSArray<OSSystemExtensionProperties *> *)properties {
	if (activationInFlight() || (atomic_load(&gFacts) & KLFactFailed)) {
		return;
	}
	unsigned int facts = 0;
	for (OSSystemExtensionProperties *p in properties) {
		facts |= KLFactPresent;
		if (p.isUninstalling) {
			facts |= KLFactRemoving;
		} else if (p.isAwaitingUserApproval) {
			facts |= KLFactAwaitingApproval;
		} else if (p.isEnabled) {
			facts |= KLFactEnabled;
		}
	}
	atomic_store(&gFacts, facts);
}

@end

// The system holds the delegate of a request weakly.
static KLActivationDelegate *activationDelegate(void) {
	static KLActivationDelegate *delegate;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		delegate = [[KLActivationDelegate alloc] init];
	});
	return delegate;
}

static KLQueryDelegate *queryDelegate(void) {
	static KLQueryDelegate *delegate;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		delegate = [[KLQueryDelegate alloc] init];
	});
	return delegate;
}

void kl_sysext_activate(const char *identifier) {
	@autoreleasepool {
		// One request at a time: a second call while one waits for the person
		// would stack prompts.
		if (activationInFlight()) {
			return;
		}
		atomic_store(&gActivating, true);
		atomic_store(&gActivatingSince, nowSeconds());
		atomic_store(&gFacts, KLFactNoAnswer);
		OSSystemExtensionRequest *request = [OSSystemExtensionRequest
		    activationRequestForExtension:[NSString stringWithUTF8String:identifier]
		                            queue:dispatch_get_main_queue()];
		request.delegate = activationDelegate();
		[[OSSystemExtensionManager sharedManager] submitRequest:request];
	}
}

void kl_sysext_refresh(const char *identifier) {
	@autoreleasepool {
		OSSystemExtensionRequest *request = [OSSystemExtensionRequest
		    propertiesRequestForExtension:[NSString stringWithUTF8String:identifier]
		                            queue:dispatch_get_global_queue(QOS_CLASS_UTILITY, 0)];
		request.delegate = queryDelegate();
		[[OSSystemExtensionManager sharedManager] submitRequest:request];
	}
}

unsigned int kl_sysext_facts(void) {
	return atomic_load(&gFacts);
}
