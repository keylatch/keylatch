package gatewayctl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/dispatch"
	"github.com/keylatch/keylatch/internal/bootstrap"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
)

// ErrUnknownBackend is returned when the requested backend is not one the
// build knows.
var ErrUnknownBackend = errors.New("unknown backend")

// BackendOps chooses and checks the vault backend that holds provider keys.
type BackendOps interface {
	// Current returns the configured backend name, empty when none is chosen.
	Current(ctx context.Context) (string, error)
	// Choose prepares name and makes it the configured backend.
	Choose(ctx context.Context, name string) error
	// Check opens the configured backend and reads from it.
	Check(ctx context.Context) error
}

// LocalBackends is the BackendOps backed by config.json and the backend registry.
type LocalBackends struct {
	Env llmcontext.Lookup
}

func (l LocalBackends) Current(context.Context) (string, error) {
	cfg, err := config.Load(paths.Config(l.Env))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return cfg.Backend, nil
}

func (l LocalBackends) Choose(ctx context.Context, name string) error {
	canonical, ok := backend.CanonicalName(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownBackend, name)
	}
	if err := backend.CheckSupported(canonical); err != nil {
		return err
	}
	insecure := false
	if cfg, err := config.Load(paths.Config(l.Env)); err == nil {
		insecure = cfg.AllowInsecureFileKEK
	}
	if _, err := bootstrap.Run(ctx, bootstrap.Options{Backend: canonical, Env: l.Env, InsecureFileKEK: insecure}); err != nil {
		return err
	}
	// bootstrap only writes a config that does not exist yet, so an existing one still needs the new backend saved.
	cfg, err := config.Load(paths.Config(l.Env))
	if err != nil {
		return err
	}
	if cfg.Backend == canonical {
		return nil
	}
	cfg.Backend = canonical
	return config.Save(paths.Config(l.Env), cfg)
}

func (l LocalBackends) Check(ctx context.Context) error {
	cfg, err := config.Load(paths.Config(l.Env))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	b, err := dispatch.Open(ctx, cfg, l.Env)
	if err != nil {
		return err
	}
	defer b.Close() //nolint:errcheck // a close failure after a successful read says nothing about the vault
	_, err = b.List(ctx, "default/")
	return err
}
