// Package opconnect implements the Backend interface using the 1Password Connect REST API.
// Uses net/http directly — no SDK.
//
// Security invariants:
//   - Never log plaintext secret values; use HMAC of path for audit.
package opconnect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	vmeta "github.com/keylatch/keylatch/internal/vault/meta"
)

// compile-time interface check.
var _ backend.Backend = (*OPConnectBackend)(nil)

// Options configures an OPConnectBackend.
type Options struct {
	ConnectURL string
	Token      string
	VaultID    string

	// HTTPClient allows injecting a custom HTTP client (used in tests).
	HTTPClient *http.Client
}

// opItem represents a 1Password item returned by the Connect API.
type opItem struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Category string    `json:"category"`
	Fields   []opField `json:"fields,omitempty"`
}

// opField represents a field within a 1Password item.
type opField struct {
	ID      string `json:"id,omitempty"`
	Label   string `json:"label,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	Type    string `json:"type,omitempty"`
	Value   string `json:"value,omitempty"`
}

// OPConnectBackend implements backend.Backend using the 1Password Connect REST API.
type OPConnectBackend struct {
	opts       Options
	httpClient *http.Client
	host       string
}

// Open creates and configures an OPConnectBackend.
func Open(opts Options) (*OPConnectBackend, error) {
	if opts.ConnectURL == "" {
		return nil, fmt.Errorf("op-connect backend: connect_url is required")
	}
	if opts.Token == "" {
		return nil, fmt.Errorf("op-connect backend: token is required")
	}
	if opts.VaultID == "" {
		return nil, fmt.Errorf("op-connect backend: vault_id is required")
	}

	if err := backend.CheckEndpoint(opts.ConnectURL); err != nil {
		return nil, fmt.Errorf("op-connect backend: connect_url: %w", err)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = backend.NewHTTPClient(30 * time.Second)
	}

	u, err := url.Parse(opts.ConnectURL)
	if err != nil {
		return nil, fmt.Errorf("op-connect backend: parse connect_url: %w", err)
	}

	return &OPConnectBackend{
		opts:       opts,
		httpClient: httpClient,
		host:       u.Host,
	}, nil
}

// Name implements backend.Backend.
func (b *OPConnectBackend) Name() string { return "op-connect" }

// Capabilities implements backend.Backend.
func (b *OPConnectBackend) Capabilities() []backend.Capability {
	return []backend.Capability{
		backend.CapList,
		backend.CapNetworkedFetch,
	}
}

// ID returns a stable unique identifier for this backend instance.
func (b *OPConnectBackend) ID() string {
	return fmt.Sprintf("op-connect:%s/%s", b.host, b.opts.VaultID)
}

// ErrAmbiguousTitle means more than one item in the vault carries the title,
// so Keylatch cannot tell which one the path names.
var ErrAmbiguousTitle = errors.New("more than one item has this title")

// findByTitle returns the one item titled exactly title, or nil when none is.
func (b *OPConnectBackend) findByTitle(ctx context.Context, title string) (*opItem, error) {
	items, err := b.listItems(ctx, title)
	if err != nil {
		return nil, err
	}
	var found *opItem
	for i := range items {
		if items[i].Title != title {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("%w: %q", ErrAmbiguousTitle, title)
		}
		found = &items[i]
	}
	return found, nil
}

// Get retrieves a secret value from 1Password Connect.
// It searches for an item by title matching path and returns the PASSWORD field.
func (b *OPConnectBackend) Get(ctx context.Context, path string) ([]byte, backend.Meta, error) {
	item, err := b.findByTitle(ctx, path)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("op-connect Get %q: %w", path, err)
	}
	if item == nil {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s", backend.ErrNotFound, path)
	}
	full, err := b.getItem(ctx, item.ID)
	if err != nil {
		return nil, backend.Meta{}, fmt.Errorf("op-connect Get %q: %w", path, err)
	}
	val := extractOPValue(full.Fields, path)
	if val == "" {
		return nil, backend.Meta{}, fmt.Errorf("%w: %s (no PASSWORD field)", backend.ErrNotFound, path)
	}
	m := backend.Meta{
		Path:     path,
		Backend:  "op-connect",
		Accessor: backend.ID(item.ID),
		Version:  1,
	}
	return []byte(val), m, nil
}

// Set stores value in the LOGIN item titled path: it updates that item's
// password field in place, or creates the item when none exists.
func (b *OPConnectBackend) Set(ctx context.Context, path string, value []byte, _ backend.Meta) error {
	existing, err := b.findByTitle(ctx, path)
	if err != nil {
		return fmt.Errorf("op-connect Set %q: %w", path, err)
	}
	if existing != nil {
		return b.updateItem(ctx, path, existing.ID, value)
	}

	item := opItem{
		Title:    path,
		Category: "LOGIN",
		Fields: []opField{
			{
				Label:   path,
				Purpose: "PASSWORD",
				Type:    "CONCEALED",
				Value:   string(value),
			},
		},
	}
	body, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("op-connect Set %q: marshal: %w", path, err)
	}
	return b.send(ctx, "Set", path, http.MethodPost, b.itemsURL(), body, http.StatusOK, http.StatusCreated)
}

// updateItem replaces the password in the stored item and PUTs the whole item
// back, keeping every key Keylatch does not model (sections, urls, tags).
func (b *OPConnectBackend) updateItem(ctx context.Context, path, id string, value []byte) error {
	raw, err := b.getItemRaw(ctx, id)
	if err != nil {
		return fmt.Errorf("op-connect Set %q: %w", path, err)
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("op-connect Set %q: decode response: %w", path, err)
	}
	var fields []map[string]json.RawMessage
	if f, ok := item["fields"]; ok {
		if err := json.Unmarshal(f, &fields); err != nil {
			return fmt.Errorf("op-connect Set %q: decode response: %w", path, err)
		}
	}
	quoted, err := json.Marshal(string(value))
	if err != nil {
		return fmt.Errorf("op-connect Set %q: marshal: %w", path, err)
	}
	target := -1
	for i, f := range fields {
		if jsonString(f["purpose"]) == "PASSWORD" {
			target = i
			break
		}
	}
	if target < 0 {
		for i, f := range fields {
			if jsonString(f["label"]) == path && jsonString(f["purpose"]) != "USERNAME" {
				target = i
				break
			}
		}
	}
	if target >= 0 {
		fields[target]["value"] = quoted
	} else {
		label, _ := json.Marshal(path)
		fields = append(fields, map[string]json.RawMessage{
			"label":   label,
			"purpose": json.RawMessage(`"PASSWORD"`),
			"type":    json.RawMessage(`"CONCEALED"`),
			"value":   quoted,
		})
	}
	if item["fields"], err = json.Marshal(fields); err != nil {
		return fmt.Errorf("op-connect Set %q: marshal: %w", path, err)
	}
	body, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("op-connect Set %q: marshal: %w", path, err)
	}
	return b.send(ctx, "Set", path, http.MethodPut, b.itemURL(id), body, http.StatusOK)
}

// send issues one authenticated write and accepts only the given statuses.
func (b *OPConnectBackend) send(ctx context.Context, op, path, method, endpoint string, body []byte, ok ...int) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("op-connect %s %q: create request: %w", op, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+b.opts.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("op-connect %s %q: %w", op, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if !slices.Contains(ok, resp.StatusCode) {
		return fmt.Errorf("op-connect %s %q: HTTP %d", op, path, resp.StatusCode)
	}
	return nil
}

func jsonString(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

func (b *OPConnectBackend) itemsURL() string {
	return fmt.Sprintf("%s/v1/vaults/%s/items", b.opts.ConnectURL, url.PathEscape(b.opts.VaultID))
}

func (b *OPConnectBackend) itemURL(id string) string {
	return b.itemsURL() + "/" + url.PathEscape(id)
}

// Delete removes the 1Password item titled path.
func (b *OPConnectBackend) Delete(ctx context.Context, path string) error {
	item, err := b.findByTitle(ctx, path)
	if err != nil {
		return fmt.Errorf("op-connect Delete %q: list: %w", path, err)
	}
	if item == nil {
		return fmt.Errorf("%w: %s", backend.ErrNotFound, path)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, b.itemURL(item.ID), nil)
	if err != nil {
		return fmt.Errorf("op-connect Delete %q: create request: %w", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+b.opts.Token)

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("op-connect Delete %q: %w", path, err)
	}
	resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", backend.ErrNotFound, path)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("op-connect Delete %q: HTTP %d", path, resp.StatusCode)
	}
	return nil
}

// List returns metadata-only entries (titles) from 1Password Connect.
func (b *OPConnectBackend) List(ctx context.Context, prefix string) ([]backend.Entry, error) {
	items, err := b.listItems(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("op-connect List: %w", err)
	}

	var entries []backend.Entry
	for _, item := range items {
		if prefix != "" && (len(item.Title) < len(prefix) || item.Title[:len(prefix)] != prefix) {
			continue
		}
		entries = append(entries, backend.Entry{
			Meta: backend.Meta{
				Path:     item.Title,
				Backend:  "op-connect",
				Accessor: backend.ID(item.ID),
				Version:  1,
			},
			Exists: true,
		})
	}
	return entries, nil
}

// GetMeta is not supported by this backend.
func (b *OPConnectBackend) GetMeta(_ context.Context, _ string) (vmeta.Meta, error) {
	return vmeta.Meta{}, backend.ErrNotSupported
}

// SetMeta is not supported by this backend.
func (b *OPConnectBackend) SetMeta(_ context.Context, _ string, _ vmeta.Meta) error {
	return backend.ErrNotSupported
}

// ListMeta is not supported by this backend.
func (b *OPConnectBackend) ListMeta(_ context.Context, _ string) ([]vmeta.Meta, error) {
	return nil, backend.ErrNotSupported
}

// GetVersioned is not supported by this backend.
func (b *OPConnectBackend) GetVersioned(_ context.Context, _ string, _ int) ([]byte, error) {
	return nil, backend.ErrNotSupported
}

// SetVersioned is not supported by this backend.
func (b *OPConnectBackend) SetVersioned(_ context.Context, _ string, _ int, _ []byte) error {
	return backend.ErrNotSupported
}

// DeleteVersioned is not supported by this backend.
func (b *OPConnectBackend) DeleteVersioned(_ context.Context, _ string, _ int) error {
	return backend.ErrNotSupported
}

// Close is a no-op for the op-connect backend.
func (b *OPConnectBackend) Close() error { return nil }

var filterEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// listItems fetches items from the Connect vault, optionally filtered by title.
func (b *OPConnectBackend) listItems(ctx context.Context, title string) ([]opItem, error) {
	endpoint := b.itemsURL()
	if title != "" {
		endpoint += "?filter=" + url.QueryEscape(`title eq "`+filterEscaper.Replace(title)+`"`)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+b.opts.Token)

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	var items []opItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return items, nil
}

// getItemRaw fetches a single item by ID and returns the response body.
func (b *OPConnectBackend) getItemRaw(ctx context.Context, itemID string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.itemURL(itemID), nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+b.opts.Token)

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w: item %s", backend.ErrNotFound, itemID)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	raw, err := backend.ReadLimited(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return raw, nil
}

// getItem fetches a single item by ID.
func (b *OPConnectBackend) getItem(ctx context.Context, itemID string) (opItem, error) {
	raw, err := b.getItemRaw(ctx, itemID)
	if err != nil {
		return opItem{}, err
	}
	var item opItem
	if err := json.Unmarshal(raw, &item); err != nil {
		return opItem{}, fmt.Errorf("decode response: %w", err)
	}
	return item, nil
}

// extractOPValue returns the PASSWORD field value, or the field labelled with
// path. It never falls back to another field, which could be the username.
func extractOPValue(fields []opField, path string) string {
	for _, f := range fields {
		if f.Purpose == "PASSWORD" {
			return f.Value
		}
	}
	for _, f := range fields {
		if f.Label == path && f.Purpose != "USERNAME" {
			return f.Value
		}
	}
	return ""
}
