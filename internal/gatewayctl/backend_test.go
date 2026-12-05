package gatewayctl_test

import (
	"context"
	"errors"
	"testing"

	"github.com/keylatch/keylatch/internal/gatewayctl"
)

func TestLocalBackendsWithoutAConfig(t *testing.T) {
	b := gatewayctl.LocalBackends{Env: isolatedEnv(t, nil)}
	name, err := b.Current(context.Background())
	if err != nil || name != "" {
		t.Errorf("Current = %q, %v; want no backend and no error", name, err)
	}
	if err := b.Check(context.Background()); err == nil {
		t.Error("Check without a configured backend must fail")
	}
}

func TestLocalBackendsRefuseAnUnknownName(t *testing.T) {
	b := gatewayctl.LocalBackends{Env: isolatedEnv(t, nil)}
	if err := b.Choose(context.Background(), "no-such-backend"); !errors.Is(err, gatewayctl.ErrUnknownBackend) {
		t.Fatalf("Choose error = %v, want ErrUnknownBackend", err)
	}
	if name, _ := b.Current(context.Background()); name != "" {
		t.Errorf("a refused backend must not be saved, Current = %q", name)
	}
}
