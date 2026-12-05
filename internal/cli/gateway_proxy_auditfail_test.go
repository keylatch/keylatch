package cli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
)

type mintRecorder struct {
	err    error
	events []audit.Event
}

func (m *mintRecorder) Emit(_ context.Context, e audit.Event) error {
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, e)
	return nil
}

func TestGitHubProxyMintIsRefusedWhenItsRecordCannotBeWritten(t *testing.T) {
	rec := &mintRecorder{}
	inj, err := newInstallationInjector(gitHubProxyParams{Connection: "gh", Audit: rec}, "github.com", "", "", installationResolved{
		Owner: "acme", Repos: []string{"acme/widgets"}, Policy: &config.GitHubAppMintPolicy{},
	})
	require.NoError(t, err)
	require.NotNil(t, inj.OnMint)

	require.NoError(t, inj.OnMint(time.Now().Add(time.Hour), nil))
	require.Len(t, rec.events, 1)
	assert.Equal(t, audit.ActionMint, rec.events[0].Action)

	rec.err = errors.New("disk full")
	assert.Error(t, inj.OnMint(time.Now().Add(time.Hour), nil), "a mint that cannot be recorded must not be used")
}
