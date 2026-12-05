package onboardsys

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/keylatch/keylatch/internal/registry"
)

func TestMain(m *testing.M) {
	if err := registry.InitFromConfig(context.Background(), func(string) string { return "" }); err != nil {
		fmt.Fprintf(os.Stderr, "onboardsys tests: load the provider catalog: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
