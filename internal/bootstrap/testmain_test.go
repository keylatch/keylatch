package bootstrap_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/bootstrap"
)

// The file backend is the fixture most tests here bootstrap; it needs the
// explicit opt-in like any other unsupported backend.
func TestMain(m *testing.M) {
	if err := os.Setenv(backend.AllowUnsupportedEnv, "file"); err != nil {
		panic(err)
	}
	bootstrap.ProbeOSKeychain = func(context.Context) error { return errors.New("no OS keychain in this test run") }
	os.Exit(m.Run())
}
