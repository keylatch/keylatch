package runner

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/registry"
)

type discardAudit struct{}

func (discardAudit) Emit(context.Context, audit.Event) error { return nil }

type noResolver struct{}

func (noResolver) Resolve(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("not used")
}

// An Anthropic connection that stores only an API key behaves as before the
// setup-token field existed: one placeholder, and no token variable in the child.
func TestAnthropicAPIKeyConnectionGetsNoSetupTokenInItsSessionEnv(t *testing.T) {
	tmpl, err := registry.Get("anthropic")
	require.NoError(t, err)
	mgr, err := placeholder.NewManager(placeholder.Config{Resolver: noResolver{}, Audit: discardAudit{}})
	require.NoError(t, err)
	t.Cleanup(mgr.Close)
	sess, err := mgr.Open(placeholder.OpenRequest{Template: tmpl})
	require.NoError(t, err)

	ph := sess.Placeholders()
	require.Len(t, ph, 1)
	require.Contains(t, ph, "api_key")

	env := PlaceholderSessionEnv(tmpl, ph, "http://127.0.0.1:1")
	var names []string
	for _, a := range env.Set {
		names = append(names, a.Name)
	}
	assert.Contains(t, names, "ANTHROPIC_API_KEY")
	assert.NotContains(t, names, "CLAUDE_CODE_OAUTH_TOKEN")
	assert.NotContains(t, env.Strip, "CLAUDE_CODE_OAUTH_TOKEN")
}
