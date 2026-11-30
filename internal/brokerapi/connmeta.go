package brokerapi

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// ConnectionMeta is the metadata record of one connection, in the shape the
// command line stores it: which provider and account it is, its runtime, the
// names of the fields it holds and their delivery, and when it was made and
// tested. It has no place for a value, and only these fields cross the socket.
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
}

// metaToken is the shape of every name a metadata record carries: providers,
// accounts, namespaces, runtimes, field names, statuses, classes and delivery
// modes. A credential that happened to sit at a metadata path does not fit it.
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
// namespace and provider match, and every name in it has the shape of a name.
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
	names := append([]string{m.Provider, m.Namespace}, m.Fields...)
	for _, s := range []string{m.Account, m.Runtime, m.Status, m.Class} {
		if s != "" {
			names = append(names, s)
		}
	}
	for field, mode := range m.LocalOnly {
		names = append(names, field, mode)
	}
	for _, s := range names {
		if !metaToken.MatchString(s) {
			return ConnectionMeta{}, errNotConnectionMeta
		}
	}
	return m, nil
}
