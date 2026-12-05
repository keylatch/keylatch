package oskeystore

import (
	"fmt"
	"unicode/utf16"
)

// Credential Manager limits, in UTF-16 units.
const (
	maxCredentialUserName = 513   // CRED_MAX_USERNAME_LENGTH
	maxCredentialTarget   = 32767 // CRED_MAX_GENERIC_TARGET_NAME_LENGTH
)

// checkCredentialLimits refuses a name Credential Manager would reject, with a clear error.
func checkCredentialLimits(service, account string) error {
	if n := len(utf16.Encode([]rune(account))); n > maxCredentialUserName {
		return fmt.Errorf("%w: the account name has %d characters; Credential Manager allows %d", ErrTooLarge, n, maxCredentialUserName)
	}
	if n := len(utf16.Encode([]rune(service + "/" + account))); n > maxCredentialTarget {
		return fmt.Errorf("%w: the item name has %d characters; Credential Manager allows %d", ErrTooLarge, n, maxCredentialTarget)
	}
	return nil
}
