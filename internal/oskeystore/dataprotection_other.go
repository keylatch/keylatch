//go:build !(darwin && cgo)

package oskeystore

import "context"

type absentStore struct{}

func (absentStore) Name() string { return "data-protection-legacy" }
func (absentStore) Get(context.Context, string, string) ([]byte, error) {
	return nil, ErrNotFound
}
func (absentStore) Set(context.Context, string, string, []byte) error { return ErrNotFound }
func (absentStore) Delete(context.Context, string, string) error      { return ErrNotFound }
func (absentStore) List(context.Context, string) ([]string, error)    { return nil, ErrNotFound }

func dataProtectionLegacy() Store { return absentStore{} }
