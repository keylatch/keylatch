package doctor

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/backend/keychain"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/paths"
)

const (
	fileBackendDoc   = "docs/backends/moving-off-file.md"
	legacyDBDoc      = "docs/backends/moving-off-file.md#legacy-macos-keychain-database"
	keychainItemsFix = "Run `keylatch doctor --fix` from Terminal on this Mac."
)

// openOSKeystore, keychainItemsApply and probeNeedsSelection are replaced in tests.
var (
	openOSKeystore     = oskeystore.Default
	keychainItemsApply = func() bool { return runtime.GOOS == "darwin" }
	// Where the store is the Secret Service, probing connects to the session bus and may start the service.
	probeNeedsSelection = func() bool { return runtime.GOOS != "darwin" && runtime.GOOS != "windows" }
)

// keychainItemServices are the services whose items keylatch keeps in the OS keychain.
var keychainItemServices = []string{
	oskeystore.ServiceSecret, oskeystore.ServiceVaultIdentity, oskeystore.ServiceFileKEK, oskeystore.ServiceGatewayCredential,
}

// selectedBackend returns the canonical name of the configured backend, or "".
func selectedBackend(env llmcontext.Lookup) string {
	cfg, err := config.Load(paths.Config(env))
	if err != nil {
		return ""
	}
	canonical, _ := backend.CanonicalName(cfg.Backend)
	return canonical
}

// checkBackendKeychain reports whether the OS keychain answers. Being
// unreachable is a warning only when keychain is the selected backend.
func checkBackendKeychain(env llmcontext.Lookup) Check {
	return func(ctx context.Context) Status {
		st := Status{Name: "backend.keychain", Section: "backends", OK: true, Tags: []string{"backend", "keychain"}}
		if probeNeedsSelection() && selectedBackend(env) != "keychain" {
			st.Detail = "skipped: the OS keychain is not the selected backend"
			return st
		}
		store, err := openOSKeystore()
		if err == nil {
			err = oskeystore.Probe(ctx, store)
		}
		if err != nil {
			if selectedBackend(env) == "keychain" {
				st.Warn = true
				st.Detail = err.Error()
				st.Fix = "Pick a backend that works in this session with `keylatch setup`, or run keylatch from a desktop login session."
				return st
			}
			st.Detail = "OS keychain unavailable here: " + err.Error()
			return st
		}
		st.Detail = "OS keychain reachable store=" + store.Name()
		if sig := oskeystore.CodeSigning(); sig.Kind != oskeystore.SigningNotApplicable {
			st.Detail += " signing=" + string(sig.Kind)
			if sig.TeamID != "" {
				st.Detail += " team=" + sig.TeamID
			}
			if sig.Kind != oskeystore.SigningDeveloperID {
				st.Detail += "; each upgrade of this build asks once per item for keychain access"
			}
		}
		return st
	}
}

// checkKeychainLegacyDB warns while the keychain database older releases created is still on disk.
func checkKeychainLegacyDB() Check {
	return func(_ context.Context) Status {
		st := Status{Name: "keychain.legacy_db", Section: "backends", OK: true, Tags: []string{"backend", "keychain"}}
		var legacy *keychain.LegacyDBError
		if err := keychain.CheckLegacyDB(""); errors.As(err, &legacy) {
			st.Warn = true
			st.Detail = "keychain database from an older release at " + legacy.Path + " is no longer read"
			st.Fix = "Move the secrets out with the release that created it, then delete the file: " + legacyDBDoc
			return st
		}
		st.Detail = "no keychain database from an older release"
		return st
	}
}

// checkKeychainItems looks, with metadata only, for items an older release left under other names,
// interrupted re-owns, and items this binary cannot read without a prompt. It never reads a value.
func checkKeychainItems() Check {
	return func(ctx context.Context) Status {
		st := Status{Name: "keychain.items", Section: "backends", OK: true, Tags: []string{"backend", "keychain"}}
		if !keychainItemsApply() {
			st.Detail = "not applicable on this platform"
			return st
		}
		store, err := openOSKeystore()
		if err != nil {
			st.Detail = "OS keychain unavailable here: " + err.Error()
			return st
		}
		var problems []string
		for _, svc := range []string{oskeystore.LegacyServiceVaultKEK, oskeystore.LegacyServiceBackend, oskeystore.ReownService} {
			accounts, err := store.List(ctx, svc)
			if err != nil && !errors.Is(err, oskeystore.ErrNotFound) {
				st.Detail = "cannot list the keychain: " + err.Error()
				return st
			}
			if len(accounts) > 0 {
				problems = append(problems, fmt.Sprintf("%d item(s) under %s", len(accounts), svc))
			}
		}
		denied := 0
		for _, svc := range keychainItemServices {
			accounts, err := store.List(ctx, svc)
			if err != nil {
				continue
			}
			for _, a := range accounts {
				if errors.Is(oskeystore.Readable(ctx, store, oskeystore.Item{Service: svc, Account: a}), oskeystore.ErrDenied) {
					denied++
				}
			}
		}
		if denied > 0 {
			problems = append(problems, fmt.Sprintf("%d item(s) this build cannot read without a prompt", denied))
		}
		if len(problems) == 0 {
			st.Detail = "keychain items are in place and readable by this binary"
			return st
		}
		st.Warn = true
		st.Detail = strings.Join(problems, "; ")
		st.Fix = keychainItemsFix
		return st
	}
}
