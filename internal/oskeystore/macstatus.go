package oskeystore

import "fmt"

// Security.framework statuses the stores tell apart.
const (
	statusItemNotFound       = -25300
	statusInteractionBlocked = -25308
	statusUserCanceled       = -128
	statusAuthFailed         = -25293
	statusDuplicateItem      = -25299
	statusNoSuchKeychain     = -25294
	statusNotAvailable       = -25291
	statusNoDefaultKeychain  = -25307
	statusMissingEntitlement = -34018
)

// osStatusError maps a Security.framework status to this package's errors; the message never holds a value.
func osStatusError(op string, status int) error {
	switch status {
	case 0:
		return nil
	case statusItemNotFound:
		return ErrNotFound
	case statusInteractionBlocked, statusUserCanceled, statusAuthFailed:
		return fmt.Errorf("%w: approve the prompt in the macOS login session (not over SSH) (OSStatus %d)", ErrDenied, status)
	case statusDuplicateItem:
		return ErrExists
	case statusNoSuchKeychain, statusNotAvailable, statusNoDefaultKeychain:
		return &UnavailableError{Reason: fmt.Sprintf("no default keychain in this session (OSStatus %d)", status)}
	}
	return fmt.Errorf("oskeystore: macOS keychain %s failed (OSStatus %d)", op, status)
}

// VaultIdentitySSHAdvice is what a user does when the vault identity needs a password this session cannot show a
// dialog for. The rotate needs the current key, so it is run at the Mac too. It is for vault identity messages only.
const VaultIdentitySSHAdvice = "run this at the Mac, or there switch the vault to a passphrase with `keylatch config keys rotate --to passphrase`"

// ApprovalAdvice tells the user how to resolve an ErrDenied on the given GOOS.
func ApprovalAdvice(goos string) string {
	switch goos {
	case "darwin":
		return "approve the prompt in the macOS login session (not over SSH), or run `keylatch doctor --fix` from Terminal on this Mac"
	case "windows":
		return "Windows Credential Manager refused access; run keylatch as the Windows user that stored the item"
	}
	return "the Secret Service prompt was dismissed or the collection is locked; unlock it in the desktop session and retry"
}

// SecretServicePurpose is the purpose attribute a Secret Service item of service carries, next to
// application=keylatch and its account.
func SecretServicePurpose(service string) string {
	switch service {
	case ServiceVaultIdentity:
		return "kek"
	case ServiceSecret:
		return "secret"
	case ServiceFileKEK:
		return "file-kek"
	case ServiceGatewayCredential:
		return "gateway-credential"
	}
	return service
}

// ItemLabel is the label an item of service and account has in prompts and Keychain Access.
func ItemLabel(service, account string) string { return keychainLabel(service, account) }

// keychainLabel names an item in the label the user sees in prompts and Keychain Access.
func keychainLabel(service, account string) string {
	use := "item"
	switch service {
	case ServiceSecret:
		use = "secret"
	case ServiceVaultIdentity, ServiceProtectedVaultIdentity:
		use = "vault identity"
	case ServiceFileKEK:
		use = "file key"
	case ServiceGatewayCredential:
		use = "gateway credential"
	}
	return "Keylatch: " + use + " " + account
}

// packedAccounts splits the NUL-terminated account list the platform code returns.
func packedAccounts(b []byte) []string {
	var out []string
	start := 0
	for i, c := range b {
		if c == 0 {
			out = append(out, string(b[start:i]))
			start = i + 1
		}
	}
	return out
}

// classifyProtection turns the guarded entries of an access list into a Protection: how many there are, how
// many ask for the keychain password, how many trust any application and how many list applications.
// An item at the protected service is never "default": whatever is not password-on-read there is weakened.
func classifyProtection(service string, entries, prompting, anyApp, listed int) Protection {
	switch {
	case entries == 0:
		return ProtectionUnknown
	case prompting == entries && anyApp == 0 && listed == 0:
		return ProtectionPasswordOnRead
	case prompting == 0 && anyApp == 0 && service != ServiceProtectedVaultIdentity:
		return ProtectionDefault
	}
	return ProtectionWeakened
}
