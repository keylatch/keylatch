package brokerapi

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ConnectionMeta is the metadata record of one connection, in the shape the
// command line stores it: which provider and account it is, its runtime, the
// names of the fields it holds and their delivery, and when it was made and
// tested, and when its credential expires. It has no place for a value, and
// only these fields cross the socket.
type ConnectionMeta struct {
	Provider   string            `json:"provider"`
	Account    string            `json:"account"`
	Namespace  string            `json:"namespace"`
	Runtime    string            `json:"runtime"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Fields     []string          `json:"fields"`
	Status     string            `json:"status"`
	LastTested *time.Time        `json:"last_tested,omitempty"`
	Class      string            `json:"class,omitempty"`
	LocalOnly  map[string]string `json:"local_only,omitempty"`
	// ExpiresAt is the earliest expiry recorded for the connection's fields.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// metaToken is the shape of the names a metadata path and its record's field
// names have: providers, categories, namespaces and secret field names.
var metaToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$`)

// IsConnectionMetaPath reports whether p names a connection's metadata record:
// <namespace>/<category>/<provider>/meta.
func IsConnectionMetaPath(p string) bool {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[3] != "meta" {
		return false
	}
	for _, s := range parts[:3] {
		if !metaToken.MatchString(s) {
			return false
		}
	}
	return true
}

// errNotConnectionMeta is the refusal for a record that is not connection
// metadata. It never quotes the record.
var errNotConnectionMeta = errors.New("the record at this path is not connection metadata")

// DecodeConnectionMeta reads the record stored at path into ConnectionMeta and
// refuses it unless it is the metadata of the connection the path names: the
// namespace and provider match, field names have the shape of names, and the
// other labels are short printable text.
// Only the decoded fields are kept, so nothing else in the stored bytes can
// reach the caller.
func DecodeConnectionMeta(path string, raw []byte) (ConnectionMeta, error) {
	if !IsConnectionMetaPath(path) {
		return ConnectionMeta{}, errNotConnectionMeta
	}
	var m ConnectionMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return ConnectionMeta{}, errNotConnectionMeta
	}
	parts := strings.Split(path, "/")
	if m.Namespace != parts[0] || m.Provider != parts[2] {
		return ConnectionMeta{}, errNotConnectionMeta
	}
	fields := slices.Clone(m.Fields)
	labels := []string{m.Account, m.Runtime, m.Status, m.Class}
	for field, mode := range m.LocalOnly {
		fields = append(fields, field)
		labels = append(labels, mode)
	}
	for _, s := range fields {
		if !metaToken.MatchString(s) {
			return ConnectionMeta{}, errNotConnectionMeta
		}
	}
	for _, s := range labels {
		if !metaLabel(s) {
			return ConnectionMeta{}, errNotConnectionMeta
		}
	}
	return m, nil
}

// metaLabel reports whether s fits a free-form label of a record, such as an
// account name: at most 128 printable characters.
func metaLabel(s string) bool {
	if utf8.RuneCountInString(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
