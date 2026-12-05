package mintsession_test

import (
	"context"
	"testing"

	"github.com/keylatch/keylatch/internal/mintsession"
	"github.com/keylatch/keylatch/internal/mintsession/mintsessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlaceholderRuntimeKeepsTheAgentPolicy(t *testing.T) {
	f := setup(t, policy())
	cred, err := f.m.Open(context.Background(), req(mintsessiontest.Owner+"/app", "contents=write"))
	require.NoError(t, err)
	_, err = cred.Value(context.Background(), mintsession.TokenField)
	require.NoError(t, err)
	assert.Equal(t, "placeholder", f.audit.Events()[0].RuntimeMode)
	cred.Close()
}
