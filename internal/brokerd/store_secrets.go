package brokerd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
)

type connCtxKey struct{}

// secretStore is what the release and service paths need of a partition's store.
type secretStore interface {
	Get(ctx context.Context, p string) ([]byte, backend.Meta, error)
	List(ctx context.Context, prefix string) ([]backend.Entry, error)
}

// errNoSecret means no stored path matches a connection and field.
var errNoSecret = errors.New("the connection has no stored value")

// storeSecrets reads connection values from a partition's store. A connection
// and field name resolve to a path by the first rule that matches: the exact
// path, connection/field, or the one stored path that ends in /connection/field.
type storeSecrets struct{ st secretStore }

func (s storeSecrets) find(ctx context.Context, connection string, fields []string) (string, error) {
	entries, err := s.st.List(ctx, "")
	if err != nil {
		return "", err
	}
	have := make([]string, 0, len(entries))
	for _, entry := range entries {
		have = append(have, entry.Path)
	}
	return findPath(have, connection, fields)
}

// findPath maps a connection name and candidate fields to a stored path. Two
// stored paths that match the same suffix are ambiguous, never guessed between.
func findPath(have []string, connection string, fields []string) (string, error) {
	set := make(map[string]bool, len(have))
	for _, p := range have {
		set[p] = true
	}
	for _, f := range fields {
		cand := connection
		if f != "" {
			cand = connection + "/" + f
		}
		if set[cand] {
			return cand, nil
		}
	}
	for _, f := range fields {
		if f == "" {
			continue
		}
		var hit []string
		for _, p := range have {
			if strings.HasSuffix(p, "/"+connection+"/"+f) {
				hit = append(hit, p)
			}
		}
		if len(hit) == 1 {
			return hit[0], nil
		}
		if len(hit) > 1 {
			return "", fmt.Errorf("the connection %q is ambiguous: %d stored fields match", connection, len(hit))
		}
	}
	return "", fmt.Errorf("%w: %q", errNoSecret, connection)
}
