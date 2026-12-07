//go:build !darwin

package oskeystore

func platformPasswordPrompt() (Store, error) {
	return nil, &UnavailableError{Reason: "the password-protected keychain store exists only on macOS"}
}
