package cli

import (
	"testing"

	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
	"github.com/stretchr/testify/assert"
)

type searchJSON struct {
	Query string `json:"query"`
	Total int    `json:"total"`
	Hits  []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Category string `json:"category"`
		Kind     string `json:"kind"`
		Verified bool   `json:"verified"`
	} `json:"hits"`
	Categories []string `json:"categories"`
}

func searchFixture(t *testing.T, entries ...appcatalog.Entry) {
	t.Helper()
	caNewVault(t, envelope.XChaCha20Poly1305)
	if len(entries) == 0 {
		entries = []appcatalog.Entry{catalogApp("acmeapp", true), catalogApp("shady", false)}
	}
	withCatalog(t, entries...)
}

func TestKindLabel(t *testing.T) {
	assert.Equal(t, "template", kindLabel(appcatalog.Item{Kind: appcatalog.KindTemplate, Verified: true}))
	assert.Equal(t, "catalog", kindLabel(appcatalog.Item{Kind: appcatalog.KindCatalog, Verified: true}))
	assert.Equal(t, "catalog (unverified)", kindLabel(appcatalog.Item{Kind: appcatalog.KindCatalog}))
}
