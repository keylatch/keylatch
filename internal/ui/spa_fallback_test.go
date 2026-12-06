//go:build !embedded_ui

package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSPAFallback(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"/api/unknown", "/__internal"} {
		rec := httptest.NewRecorder()
		spaFallbackHandler(rec, httptest.NewRequest(http.MethodGet, p, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, p)
	}
	rec := httptest.NewRecorder()
	NewSPAFileServer().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "text/html; charset=utf-8", rec.Header().Get("Content-Type"))
	assert.Contains(t, rec.Body.String(), "UI assets are not embedded")
}
