package session

import (
	"sort"
	"sync/atomic"
	"time"
)

// StatsSchema identifies the stats document.
const StatsSchema = "keylatch.egress.session/v1"

// Session states.
const (
	StateOpen      = "open"
	StateClosed    = "closed"
	StateExpired   = "expired"
	StateSuspended = "suspended"
)

// maxStatEntries bounds the host and denied tables; overflow only reaches totals.
const maxStatEntries = 1024

// Stats is the per-job audit document; it never holds a placeholder, decoy or credential.
type Stats struct {
	Schema        string         `json:"schema"`
	Session       string         `json:"session"`
	State         string         `json:"state"`
	CloseReason   string         `json:"close_reason,omitempty"`
	OpenedAt      time.Time      `json:"opened_at"`
	ExpiresAt     time.Time      `json:"expires_at"`
	ClosedAt      *time.Time     `json:"closed_at,omitempty"`
	PolicyVersion int            `json:"policy_version"`
	Totals        Totals         `json:"totals"`
	Hosts         []HostStats    `json:"hosts"`
	Denied        []DeniedStats  `json:"denied"`
	PolicyChanges []PolicyChange `json:"policy_changes"`
	Truncated     bool           `json:"truncated,omitempty"`
}

// Totals are the session-wide counters. Bytes are counted on the guest side.
type Totals struct {
	Connections int64 `json:"connections"`
	Allowed     int64 `json:"allowed"`
	Denied      int64 `json:"denied"`
	// DeniedUntracked counts refusals that did not fit the denied table.
	DeniedUntracked  int64 `json:"denied_untracked"`
	Intercepted      int64 `json:"intercepted"`
	Tunnels          int64 `json:"tunnels"`
	Requests         int64 `json:"requests"`
	Substitutions    int64 `json:"substitutions"`
	MaxSubstitutions int   `json:"max_substitutions"`
	CapReached       bool  `json:"cap_reached"`
	BytesIn          int64 `json:"bytes_in"`
	BytesOut         int64 `json:"bytes_out"`
	ClosedByPolicy   int64 `json:"closed_by_policy"`
}

// HostStats are the counters of one destination.
type HostStats struct {
	Host           string `json:"host"`
	Mode           string `json:"mode"`
	Connections    int64  `json:"connections"`
	Requests       int64  `json:"requests"`
	Substitutions  int64  `json:"substitutions"`
	BytesIn        int64  `json:"bytes_in"`
	BytesOut       int64  `json:"bytes_out"`
	ClosedByPolicy int64  `json:"closed_by_policy"`
}

// DeniedStats counts the refusals of one destination for one reason.
type DeniedStats struct {
	Host   string    `json:"host"`
	Reason string    `json:"reason"`
	Count  int64     `json:"count"`
	LastAt time.Time `json:"last_at"`
}

// PolicyChange is one live allowlist switch.
type PolicyChange struct {
	At      time.Time `json:"at"`
	Version int       `json:"version"`
	Allow   []string  `json:"allow"`
	Closed  int       `json:"closed"`
}

type hostStat struct {
	host, mode                                                              string
	connections, requests, substitutions, bytesIn, bytesOut, closedByPolicy atomic.Int64
}

type deniedKey struct{ host, reason string }

type deniedStat struct {
	count int64
	last  time.Time
}

func sortedHosts(in []HostStats) []HostStats {
	sort.Slice(in, func(i, j int) bool { return in[i].Host < in[j].Host })
	return in
}
