//go:build !(darwin && cgo)

package oskeystore

func dataProtectionLegacy() Store { return absentStore{} }
