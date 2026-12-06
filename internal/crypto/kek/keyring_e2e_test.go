//go:build keylatch_e2e

package kek

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestE2EEnvironment_PlainKeychainIdentityIsOptIn(t *testing.T) {
	prev := plainMacIdentity
	t.Cleanup(func() { plainMacIdentity = prev })

	plainMacIdentity = func() bool { return false }
	t.Setenv("KEYLATCH_E2E_PLAIN_KEYCHAIN_IDENTITY", "")
	applyE2EEnvironment()
	assert.False(t, plainMacIdentity(), "off unless the variable is set")

	t.Setenv("KEYLATCH_E2E_PLAIN_KEYCHAIN_IDENTITY", "1")
	applyE2EEnvironment()
	assert.True(t, plainMacIdentity())
}
