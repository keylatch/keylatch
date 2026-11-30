package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// A denied entry that keeps its executables and units takes them live when it
// flips to allow, so the person approving is told what was kept.
func TestAllowedRuleListsWhatADeniedEntryKeeps(t *testing.T) {
	old := connpolicy.CallerRule{
		Exe:         []string{"/usr/bin/tool"},
		Units:       []string{"tool.service"},
		MaxRequests: 5,
		TTL:         "1h",
		Runtimes:    []string{"placeholder"},
	}
	rule, notes := allowedRule(callerkind.Host, nil, nil, "")(old)
	require.True(t, rule.Allow)
	got := strings.Join(notes, ", ")
	for _, want := range []string{"1 executable pattern(s)", "1 unit(s)", "max_requests 5", "ttl 1h", "runtimes placeholder"} {
		assert.Contains(t, got, want)
	}

	// What a flag sets is not "kept".
	_, notes = allowedRule(callerkind.Host, nil, []string{"adapter"}, "30m")(old)
	assert.NotContains(t, strings.Join(notes, ", "), "ttl")
	assert.NotContains(t, strings.Join(notes, ", "), "runtimes")

	// A fresh entry keeps nothing.
	if _, notes := allowedRule(callerkind.Host, nil, nil, "")(connpolicy.CallerRule{}); len(notes) != 0 {
		t.Fatalf("a new entry reported %v", notes)
	}
}
