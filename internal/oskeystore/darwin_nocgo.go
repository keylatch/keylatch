//go:build darwin && !cgo

package oskeystore

const noCgoReason = "the macOS keychain needs a keylatch built with cgo (CGO_ENABLED=1); this binary was built without it. Install a release build or rebuild with cgo"

func platformDefault() (Store, error) { return nil, &UnavailableError{Reason: noCgoReason} }

func platformPasswordPrompt() (Store, error) { return nil, &UnavailableError{Reason: noCgoReason} }
