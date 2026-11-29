package cli

import (
	"context"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
)

// connectionAbsent reports whether b definitely holds nothing for the
// connection. It lists metadata only and never reads a value.
//
// Backends shape their listings differently: most return the full path
// (default/<category>/<connection>/meta), the keychain returns
// default/<connection>/<field>, and Vault lists one directory level. So it asks
// for two prefixes, the connection's own directory and default/<connection>,
// and counts an entry that names the connection as a whole path segment.
// Anything uncertain (a List error) answers false, so the run path reports the
// problem instead of a wrong "no connection".
func connectionAbsent(ctx context.Context, b backend.Backend, connection, connPath string) bool {
	parent := ""
	if i := strings.LastIndex(connPath, "/"); i >= 0 {
		parent = connPath[:i]
	}
	for _, prefix := range []string{parent, "default/" + connection} {
		if prefix == "" {
			continue
		}
		entries, err := b.List(ctx, prefix)
		if err != nil {
			return false
		}
		for _, e := range entries {
			if namesConnection(e.Meta.Path, connection) {
				return false
			}
		}
	}
	return true
}

func namesConnection(entryPath, connection string) bool {
	for _, seg := range strings.Split(entryPath, "/") {
		if seg == connection {
			return true
		}
	}
	return false
}
