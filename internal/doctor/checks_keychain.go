package doctor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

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
	// An old copy `doctor --fix` could not remove is still readable without the keychain password.
	vaultIdentityLeftoverFix = keychainItemsFix + " If an old item stays, delete it in Keychain Access."
)

// keychainBound caps each keychain check: a session that cannot show a prompt (SSH, a service) would
// otherwise leave the call waiting on a dialog nobody sees.
var keychainBound = 5 * time.Second

// openOSKeystore, openPasswordPromptStore, keychainItemsApply, probeNeedsSelection and keychainBound are replaced in tests.
var (
	openOSKeystore          = oskeystore.Default
	openPasswordPromptStore = oskeystore.PasswordPromptStore
	keychainItemsApply      = func() bool { return runtime.GOOS == "darwin" }
	// Where the store is the Secret Service, probing connects to the session bus and may start the service.
	probeNeedsSelection = func() bool { return runtime.GOOS != "darwin" && runtime.GOOS != "windows" }
)

// keychainItemServices are the services whose items keylatch keeps in the OS keychain and may re-create
// through the plain store. The vault identity services are left out: re-creating that item through the plain
// store would drop the keychain password it requires; keychain.vault_identity looks after it.
var keychainItemServices = []string{
	oskeystore.ServiceSecret, oskeystore.ServiceFileKEK, oskeystore.ServiceGatewayCredential,
}

// keychainSkipped turns a call that outlived keychainBound into a skipped check, and a stopped parent into its own error.
func keychainSkipped(parent context.Context, st Status, err error) (Status, bool) {
	ended := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
	switch {
	case err == nil || !ended:
		return st, false
	case parent.Err() != nil:
		st.Detail = "the keychain check was stopped: " + parent.Err().Error()
	case errors.Is(err, context.DeadlineExceeded):
		st.Detail = fmt.Sprintf("skipped: the OS keychain did not answer within %s (no GUI session, or a prompt this session cannot show)", keychainBound)
	default:
		return st, false
	}
	return st, true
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
		parent := ctx
		ctx, cancel := context.WithTimeout(parent, keychainBound)
		defer cancel()
		store, err := openOSKeystore()
		if err == nil {
			err = oskeystore.Probe(ctx, store)
		}
		if skipped, ok := keychainSkipped(parent, st, err); ok {
			return skipped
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
		parent := ctx
		ctx, cancel := context.WithTimeout(parent, keychainBound)
		defer cancel()
		store, err := openOSKeystore()
		if err != nil {
			st.Detail = "OS keychain unavailable here: " + err.Error()
			return st
		}
		var problems []string
		for _, svc := range []string{oskeystore.LegacyServiceVaultKEK, oskeystore.LegacyServiceBackend, oskeystore.ReownService} {
			accounts, err := store.List(ctx, svc)
			if skipped, ok := keychainSkipped(parent, st, err); ok {
				return skipped
			}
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
			if skipped, ok := keychainSkipped(parent, st, err); ok {
				return skipped
			}
			if err != nil {
				continue
			}
			for _, a := range accounts {
				err := oskeystore.Readable(ctx, store, oskeystore.Item{Service: svc, Account: a})
				if skipped, ok := keychainSkipped(parent, st, err); ok {
					return skipped
				}
				if errors.Is(err, oskeystore.ErrDenied) {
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

// checkKeychainVaultIdentity reports, with metadata only, whether macOS asks for the keychain password
// before it releases the vault identity, whether any copy of it sits in an unprotected item, and whether
// an interrupted re-own left a staging copy behind.
func checkKeychainVaultIdentity() Check {
	return func(ctx context.Context) Status {
		st := Status{Name: "keychain.vault_identity", Section: "backends", OK: true, Tags: []string{"backend", "keychain"}}
		if !keychainItemsApply() {
			st.Detail = "not applicable on this platform"
			return st
		}
		parent := ctx
		ctx, cancel := context.WithTimeout(parent, keychainBound)
		defer cancel()
		plain, err := openOSKeystore()
		if err != nil {
			st.Detail = "OS keychain unavailable here: " + err.Error()
			return st
		}
		protected, err := openPasswordPromptStore()
		if err != nil {
			st.Detail = "OS keychain unavailable here: " + err.Error()
			return st
		}
		held, err := protected.List(ctx, oskeystore.ServiceProtectedVaultIdentity)
		if skipped, ok := keychainSkipped(parent, st, err); ok {
			return skipped
		}
		if err != nil {
			st.Detail = "cannot list the keychain: " + err.Error()
			return st
		}
		var problems []string
		counts := map[oskeystore.Protection]int{}
		for _, a := range held {
			p, err := oskeystore.ProtectionOf(ctx, protected, oskeystore.Item{Service: oskeystore.ServiceProtectedVaultIdentity, Account: a})
			if skipped, ok := keychainSkipped(parent, st, err); ok {
				return skipped
			}
			if err != nil {
				p = oskeystore.ProtectionUnknown
			}
			counts[p]++
		}
		protectedCount := counts[oskeystore.ProtectionPasswordOnRead]
		delete(counts, oskeystore.ProtectionPasswordOnRead)
		for _, p := range slices.Sorted(maps.Keys(counts)) {
			problems = append(problems, fmt.Sprintf("%d vault identity item(s) are %s", counts[p], p))
		}
		staged, err := protected.List(ctx, oskeystore.ReownService)
		if skipped, ok := keychainSkipped(parent, st, err); ok {
			return skipped
		}
		if err != nil {
			st.Detail = "cannot list the keychain: " + err.Error()
			return st
		}
		if n := countStagedIdentities(staged); n > 0 {
			problems = append(problems, fmt.Sprintf("%d interrupted re-own(s) of the vault identity", n))
		}
		leftover := false
		for _, svc := range []string{oskeystore.ServiceVaultIdentity, oskeystore.LegacyServiceVaultKEK} {
			accounts, err := plain.List(ctx, svc)
			if skipped, ok := keychainSkipped(parent, st, err); ok {
				return skipped
			}
			if err != nil {
				st.Detail = "cannot list the keychain: " + err.Error()
				return st
			}
			n := 0
			for _, a := range accounts {
				if svc == oskeystore.ServiceVaultIdentity || oskeystore.IsVaultIdentityAccount(a) {
					n++
				}
			}
			if n > 0 {
				leftover = true
				problems = append(problems, fmt.Sprintf("%d vault identity not protected by macOS under %s", n, svc))
			}
		}
		if len(problems) == 0 {
			if protectedCount == 0 {
				st.Detail = "no vault identity in the macOS keychain"
				return st
			}
			st.Detail = fmt.Sprintf("%d vault identity item(s): %s (enforced by macOS)", protectedCount, oskeystore.ProtectionPasswordOnRead)
			return st
		}
		st.Warn = true
		st.Detail = strings.Join(problems, "; ")
		st.Fix = keychainItemsFix
		if leftover {
			st.Fix = vaultIdentityLeftoverFix
		}
		return st
	}
}

// countStagedIdentities counts the staging rows that hold a vault identity.
func countStagedIdentities(rows []string) int {
	n := 0
	for _, row := range rows {
		if strings.HasPrefix(row, oskeystore.ServiceProtectedVaultIdentity+"\n") {
			n++
		}
	}
	return n
}
