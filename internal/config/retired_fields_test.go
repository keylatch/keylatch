package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/keylatch/keylatch/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const retiredBase = `"version":1,"backend":"file","default_namespace":"work",` +
	`"gateway":{"endpoint":"http://127.0.0.1:7878","mode":"local","service":{"listen":"127.0.0.1:7878","github_mint":"gh"}},` +
	`"audit":{"enabled":true,"max_size_bytes":5242880},"ui":{"bind":"127.0.0.1"}`

func writeRetired(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(p, []byte("{"+body+"}"), 0o600))
	return p
}

func TestLoad_RetiredTelemetryAccepted(t *testing.T) {
	p := writeRetired(t, retiredBase+`,"telemetry":{"enabled":false,"sink":"local"}`)

	c, err := config.Load(p)
	require.NoError(t, err)
	assert.Equal(t, "file", c.Backend)
	require.NotNil(t, c.Gateway)
	require.NotNil(t, c.Gateway.Service)
	assert.Equal(t, "127.0.0.1:7878", c.Gateway.Service.Listen)
	assert.Equal(t, "gh", c.Gateway.Service.GitHubMint)
}

func TestLoad_RetiredCustomTelemetryAccepted(t *testing.T) {
	p := writeRetired(t, retiredBase+`,"mode":"custom","custom":{"canary_injection_enabled":true,"experimental_gated":true,"telemetry_enabled":true}`)

	c, err := config.Load(p)
	require.NoError(t, err)
	require.NotNil(t, c.Custom)
	assert.Equal(t, config.CustomModeConfig{CanaryInjectionEnabled: true, ExperimentalGated: true}, *c.Custom)
}

func TestLoad_OtherUnknownFieldsStillRejected(t *testing.T) {
	for name, body := range map[string]string{
		"top level":        retiredBase + `,"telemetry":{"enabled":false,"sink":"local"},"surprise":1`,
		"inside custom":    retiredBase + `,"custom":{"telemetry_enabled":true,"surprise":true}`,
		"inside telemetry": retiredBase + `,"telemetry":{"enabled":false,"surprise":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := config.Load(writeRetired(t, body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unknown field")
		})
	}
}

func TestSave_DropsRetiredFields(t *testing.T) {
	p := writeRetired(t, retiredBase+`,"telemetry":{"enabled":true,"sink":"local"},"custom":{"canary_injection_enabled":true,"telemetry_enabled":true}`)
	c, err := config.Load(p)
	require.NoError(t, err)
	require.NoError(t, config.Save(p, c))

	data, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "telemetry")
	_, err = config.Load(p)
	require.NoError(t, err)
}
