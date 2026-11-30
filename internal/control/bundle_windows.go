package control

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// storeRoots is the PEM of the Windows trusted root store, which holds no bundle file.
func storeRoots() ([]byte, error) {
	name, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil, err
	}
	store, err := windows.CertOpenSystemStore(0, name)
	if err != nil {
		return nil, fmt.Errorf("open the root certificate store: %w", err)
	}
	defer windows.CertCloseStore(store, 0) //nolint:errcheck
	var out bytes.Buffer
	var cert *windows.CertContext
	for {
		// Enumerating frees the previous context.
		cert, _ = windows.CertEnumCertificatesInStore(store, cert) // the error only says the enumeration ended
		if cert == nil {
			break
		}
		der := unsafe.Slice(cert.EncodedCert, cert.Length)
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, err
		}
	}
	if out.Len() == 0 {
		return nil, errNoSystemRoots
	}
	return out.Bytes(), nil
}
