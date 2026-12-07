package cli

import (
	"github.com/keylatch/keylatch/internal/appcatalog"
	"github.com/keylatch/keylatch/internal/registry"
)

// loadCatalog returns the catalog entries; tests replace it to inject entries.
var loadCatalog = appcatalog.Entries

// isTemplateID reports whether id is a provider template. A custom secret is
// registered like a template but is not one.
func isTemplateID(id string) bool {
	t, err := registry.Get(id)
	return err == nil && t.Custom == nil
}

// catalogIndex indexes the provider templates and the catalog apps. A catalog id
// that is also a template id is left out: the template always wins.
func catalogIndex() (*appcatalog.Index, error) {
	entries, err := loadCatalog()
	if err != nil {
		return nil, opFailed("%v", err)
	}
	var items []appcatalog.Item
	for _, t := range registry.List() {
		if t.Custom == nil {
			items = append(items, appcatalog.Item{ID: t.Provider, Name: t.DisplayName, Category: t.Category, Kind: appcatalog.KindTemplate})
		}
	}
	for _, it := range appcatalog.Items(entries) {
		if !isTemplateID(it.ID) {
			items = append(items, it)
		}
	}
	return appcatalog.NewIndex(items), nil
}

// catalogEntry returns the catalog app with this id. A template id is never one.
func catalogEntry(id string) (appcatalog.Entry, bool) {
	if isTemplateID(id) {
		return appcatalog.Entry{}, false
	}
	entries, err := loadCatalog()
	if err != nil {
		return appcatalog.Entry{}, false
	}
	for _, e := range entries {
		if e.App == id {
			return e, true
		}
	}
	return appcatalog.Entry{}, false
}

func kindLabel(it appcatalog.Item) string {
	switch {
	case it.Kind == appcatalog.KindCatalog && !it.Verified:
		return "catalog (unverified)"
	case it.Kind == appcatalog.KindCatalog:
		return "catalog"
	}
	return string(it.Kind)
}
