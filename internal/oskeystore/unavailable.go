//go:build !(linux || freebsd || openbsd || netbsd)

package oskeystore

func platformDefault() (Store, error) {
	return nil, &UnavailableError{Reason: "no OS keychain on this platform"}
}
