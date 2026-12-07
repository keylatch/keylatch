package cli

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/contained"
)

func sandboxReport(supported bool, caps ...contained.Capability) contained.Report {
	return contained.Report{Backend: "linux", Supported: supported, Capabilities: caps}
}

func TestSandboxReportTextMarksFailuresAndWarnings(t *testing.T) {
	r := sandboxReport(false,
		contained.Capability{Name: "user_namespace", OK: true, Detail: "unprivileged user namespaces enabled"},
		contained.Capability{Name: "seccomp", OK: false, Detail: "filter rejected"},
		contained.Capability{Name: "cgroups", OK: false, Detail: "no delegated cgroup"},
	)
	var out bytes.Buffer
	require.NoError(t, writeSandboxReport(&out, r, false))
	text := out.String()
	assert.Contains(t, text, "keylatch doctor --sandbox: backend=linux")
	assert.Contains(t, text, "[ ok ] user_namespace: unprivileged user namespaces enabled")
	assert.Contains(t, text, "[FAIL] seccomp: filter rejected", "a required capability that is missing fails")
	assert.Contains(t, text, "[warn] cgroups: no delegated cgroup", "an optional one only warns")
	assert.Contains(t, text, "no run falls back to an uncontained one")
	assert.NotContains(t, text, "The contained runtime is available.")
}

func TestSandboxReportTextWhenSupported(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeSandboxReport(&out, sandboxReport(true, contained.Capability{Name: "seccomp", OK: true}), false))
	assert.Contains(t, out.String(), "The contained runtime is available.")
}

func TestSandboxReportJSONCarriesTheSchema(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, writeSandboxReport(&out, sandboxReport(true, contained.Capability{Name: "seccomp", OK: true}), true))
	var doc struct {
		Schema       string `json:"_schema"`
		Backend      string `json:"backend"`
		Supported    bool   `json:"supported"`
		Capabilities []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"capabilities"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &doc))
	assert.Equal(t, "v1", doc.Schema)
	assert.Equal(t, "linux", doc.Backend)
	assert.True(t, doc.Supported)
	require.Len(t, doc.Capabilities, 1)
	assert.Equal(t, "seccomp", doc.Capabilities[0].Name)
}

func TestSandboxExitCodeFollowsTheDoctorTiers(t *testing.T) {
	ok := contained.Capability{Name: "seccomp", OK: true}
	optionalMissing := contained.Capability{Name: "cgroups", OK: false}
	assert.Equal(t, doctorExitOK, sandboxExitCode(sandboxReport(true, ok)))
	assert.Equal(t, doctorExitWarnings, sandboxExitCode(sandboxReport(true, ok, optionalMissing)))
	assert.Equal(t, doctorExitFailure, sandboxExitCode(sandboxReport(false, contained.Capability{Name: "seccomp"}, ok)))
}
