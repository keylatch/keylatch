package brokerd

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keylatch/keylatch/internal/winpipe"
)

func TestHelpersTakeOnlyAPipeToken(t *testing.T) {
	never := func(*winpipe.Conn) { t.Error("a connection was served") }
	for name, args := range map[string][]string{
		"no arguments":      nil,
		"only the name":     {WindowsSandboxServiceName},
		"a relative path":   {WindowsSandboxServiceName, `..\x`},
		"a pipe of its own": {WindowsSandboxServiceName, `\\.\pipe\other`},
		"two arguments":     {WindowsSandboxServiceName, "a", "b"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, serveHelper(context.Background(), args, sandboxHelper, never))
			assert.Error(t, ServeSandboxHelper(context.Background(), args))
		})
	}
}

func TestHelperPipesAreOnePerKind(t *testing.T) {
	assert.NotSame(t, thePromptPipe, theSandboxPipe)
	assert.Equal(t, WindowsPromptServiceName, thePromptPipe.svc.Name)
	assert.Equal(t, WindowsSandboxServiceName, theSandboxPipe.svc.Name)
	_, err := theSandboxPipe.dial(context.Background())
	assert.ErrorContains(t, err, "has not been started")
}
