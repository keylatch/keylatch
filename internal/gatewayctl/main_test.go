package gatewayctl_test

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
)

// helperEnv switches this test binary into a stand-in for `keylatch gateway up`.
const helperEnv = "GATEWAYCTL_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) != "" {
		runHelperGateway()
		return
	}
	dir, err := os.MkdirTemp("", "gatewayctl-registry")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	env := func(k string) string {
		if k == "KEYLATCH_CONFIG_DIR" {
			return dir
		}
		return ""
	}
	if err := registry.InitFromConfig(context.Background(), env); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
