package connections

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
)

// unavailableStore cannot answer a read, as a store behind a broker that is
// down cannot.
type unavailableStore struct{ *mockStore }

func (unavailableStore) Get(context.Context, string) ([]byte, backend.Meta, error) {
	return nil, backend.Meta{}, fmt.Errorf("%w: down", backend.ErrUnavailable)
}

// A store that cannot answer is reported, not shown as one with no
// connections.
func TestStatusReportsAStoreThatCannotAnswer(t *testing.T) {
	statuses, err := Status(context.Background(), StatusOptions{}, unavailableStore{newMockStore()})
	if !errors.Is(err, backend.ErrUnavailable) || statuses != nil {
		t.Fatalf("Status = %v, %v; want the store's failure", statuses, err)
	}
}
