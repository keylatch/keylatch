package ui_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/keylatch/keylatch/internal/ui"
	"github.com/stretchr/testify/assert"
)

// The UI serves only routes that return real data. Routes that once answered
// with placeholder data are gone, at every scope.
func TestUIRoutesWithoutRealDataAreNotMounted(t *testing.T) {
	t.Parallel()
	paths := []struct{ method, path string }{
		{http.MethodGet, "/v1/receipts"},
		{http.MethodPost, "/v1/receipts"},
		{http.MethodGet, "/v1/receipts/stream"},
		{http.MethodGet, "/api/audit/summary"},
		{http.MethodGet, "/api/agent/snippet"},
		{http.MethodPost, "/api/agent/setup"},
	}
	for _, scope := range []ui.UISessionScope{ui.ScopeStatusOnly, ui.ScopeSetup, ui.ScopeAdmin, ui.ScopeTokenMinting} {
		srv, session := gatewayServer(t, scope, false)
		for _, p := range paths {
			t.Run(fmt.Sprintf("%s %s %s", scope, p.method, p.path), func(t *testing.T) {
				assert.Equal(t, http.StatusNotFound, call(srv, session, p.method, p.path, true).Code)
			})
		}
	}
}
