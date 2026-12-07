package oskeystore

import "context"

// absentStore stands for an item source that does not exist on this platform: every call reports ErrNotFound.
type absentStore struct{}

func (absentStore) Name() string { return "absent" }
func (absentStore) Get(context.Context, string, string) ([]byte, error) {
	return nil, ErrNotFound
}
func (absentStore) Set(context.Context, string, string, []byte) error { return ErrNotFound }
func (absentStore) Delete(context.Context, string, string) error      { return ErrNotFound }
func (absentStore) List(context.Context, string) ([]string, error)    { return nil, ErrNotFound }
