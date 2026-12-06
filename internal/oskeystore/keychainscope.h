#ifndef KEYLATCH_KEYCHAINSCOPE_H
#define KEYLATCH_KEYCHAINSCOPE_H

#include <Security/Security.h>

// Returns the keychain a call is confined to, retained, or NULL with *status set: the given one, else the
// user's default keychain. The search list is never used, so a keychain added to it cannot shadow an item.
static inline SecKeychainRef klScope(const void *keychain, OSStatus *status) {
	*status = errSecSuccess;
	if (keychain != NULL) return (SecKeychainRef)CFRetain((CFTypeRef)keychain);
	SecKeychainRef scope = NULL;
	*status = SecKeychainCopyDefault(&scope);
	if (*status == errSecSuccess && scope == NULL) *status = errSecNoDefaultKeychain;
	return scope;
}

#endif
