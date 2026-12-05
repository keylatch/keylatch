// Package liveproven lists the provider templates that the nightly live suite
// (tests/live) exercises against the real service, and the runtime modes it
// proves for each. Every other template is labelled community.
package liveproven

import (
	_ "embed"
	"encoding/json"
	"sort"
)

// Status labels a template in listings and in the provider catalog.
const (
	StatusLiveProven = "live-proven"
	StatusCommunity  = "community"
)

// The file is a copy of release-checks/live-proven.json; a test keeps the two
// identical.
//
//go:embed live-proven.json
var data []byte

var templates = mustParse(data)

func mustParse(b []byte) map[string][]string {
	var f struct {
		Templates map[string][]string `json:"templates"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		panic("liveproven: " + err.Error())
	}
	return f.Templates
}

// Modes returns the runtime modes proven live for the template, or nil.
func Modes(id string) []string {
	return append([]string(nil), templates[id]...)
}

// Proven reports whether the template is live-proven.
func Proven(id string) bool {
	_, ok := templates[id]
	return ok
}

// Status returns StatusLiveProven for a proven template and StatusCommunity
// for every other one.
func Status(id string) string {
	if Proven(id) {
		return StatusLiveProven
	}
	return StatusCommunity
}

// IDs returns the proven template ids in sorted order.
func IDs() []string {
	ids := make([]string, 0, len(templates))
	for id := range templates {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
