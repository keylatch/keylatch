package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/doctor"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/oskeystore"
	"github.com/keylatch/keylatch/internal/paths"
)

// repairableChecks maps the doctor check Names with a safe, idempotent
// automated repair to the prompt that asks for confirmation. Deliberately
// narrow: many failure classes (missing bootstrap, wrong backend selected, an
// external CLI not installed) have no safe automated fix, and "repairing"
// them would mean guessing user intent.
var repairableChecks = map[string]string{
	"keychain.items":          "Move and re-own Keylatch's keychain items for this binary (one macOS prompt per item)?",
	"keychain.vault_identity": "Protect the vault identity with the login keychain password (one macOS prompt per item)?",
}

// repairs runs the repair of one check; the keys match repairableChecks.
var repairs = map[string]func(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error{
	"keychain.items":          repairKeychainItems,
	"keychain.vault_identity": repairVaultIdentity,
}

// identityStoreForRepair and protectVaultIdentities are replaced in tests.
var (
	identityStoreForRepair = kek.DefaultIdentityStore
	protectVaultIdentities = kek.ProtectVaultIdentities
)

// runDoctorRepair implements `keylatch doctor --fix`: it runs the repairs of
// repairableChecks and prints the check's own Fix hint for everything else.
// yes=true skips the per-check confirmation prompt. When anything was
// repaired, doctor runs again so the caller sees the state after the repair.
func runDoctorRepair(ctx context.Context, stdout, stderr io.Writer, report doctor.Report, env llmcontext.Lookup, yes bool) doctor.Report {
	var anyRepaired bool
	for _, s := range report.Checks {
		if s.OK && !s.Warn {
			continue
		}
		prompt, repairable := repairableChecks[s.Name]
		if !repairable {
			if s.Fix != "" {
				fmt.Fprintf(stdout, "  [no automated repair] %s: run: %s\n", s.Name, s.Fix)
			} else {
				fmt.Fprintf(stdout, "  [no automated repair] %s\n", s.Name)
			}
			continue
		}
		if !yes {
			fmt.Fprintf(stdout, "%s [y/N]: ", prompt)
			ans := strings.ToLower(strings.TrimSpace(readLine()))
			if ans != "y" && ans != "yes" {
				fmt.Fprintf(stdout, "  skipped %s (not confirmed; pass --yes to skip this prompt)\n", s.Name)
				continue
			}
		}
		if err := repairs[s.Name](ctx, stdout, stderr, env); err != nil {
			fmt.Fprintf(stderr, "  repair %s failed: %v\n", s.Name, err)
			continue
		}
		fmt.Fprintf(stdout, "  repaired %s\n", s.Name)
		anyRepaired = true
	}
	if !anyRepaired {
		return report
	}
	fresh, err := doctor.Run(ctx, doctor.Options{Verbose: true, Env: env})
	if err != nil {
		fmt.Fprintf(stderr, "  doctor: re-check after repair failed: %v\n", err)
		return report
	}
	return fresh
}

// repairKeychainItems finishes interrupted re-owns, moves what older releases
// left under other names, and re-creates every item this binary cannot read
// without a prompt. A failure on one item is reported and the rest continue.
func repairKeychainItems(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error {
	store, err := openOSKeystore()
	if err != nil {
		return err
	}
	var failed []error
	fail := func(what string, err error) {
		if errors.Is(err, oskeystore.ErrDenied) {
			err = fmt.Errorf("%w; run `keylatch doctor --fix` from Terminal on this Mac, not over SSH", err)
		}
		fmt.Fprintf(stderr, "  %s: %v\n", what, err)
		failed = append(failed, fmt.Errorf("%s: %w", what, err))
	}

	if n, err := oskeystore.ResumeReown(ctx, store); err != nil {
		fail("finish interrupted re-owns", err)
	} else if n > 0 {
		fmt.Fprintf(stdout, "  finished %d interrupted re-own(s)\n", n)
	}

	// The vault identity is finished through its own password-on-read store, never the plain one.
	if n, err := protectIdentities(ctx, stdout, env); n > 0 {
		fmt.Fprintf(stdout, "  protected %d vault identity item(s)\n", n)
		if err != nil {
			fail("protect the vault identity", err)
		}
	} else if err != nil && !errors.Is(err, oskeystore.ErrUnavailable) {
		fail("protect the vault identity", err)
	}

	// Moves go through the identity check; opening the vault moves an old copy only after the vault opened with it.
	n, report, err := kek.MigrateLegacyKeychain(ctx, store, vaultIdentityCheck(env))
	printIdentityReport(stdout, report)
	if err != nil {
		fail("move the old vault keys", err)
	} else if n > 0 {
		fmt.Fprintf(stdout, "  moved %d old vault key item(s)\n", n)
	}

	inbox, err := store.List(ctx, oskeystore.LegacyServiceBackend)
	if err != nil && !errors.Is(err, oskeystore.ErrNotFound) {
		fail("list gateway credentials", err)
	}
	for _, name := range inbox {
		if err := moveGatewayInbox(ctx, store, name); err != nil {
			fail("move gateway credential "+name, err)
			continue
		}
		fmt.Fprintf(stdout, "  moved gateway credential %s\n", name)
	}

	// The vault identity items are not re-owned here: the plain store would re-create them without the keychain password.
	for _, svc := range []string{oskeystore.ServiceSecret, oskeystore.ServiceFileKEK, oskeystore.ServiceGatewayCredential} {
		accounts, err := store.List(ctx, svc)
		if err != nil {
			fail("list "+svc, err)
			continue
		}
		for _, a := range accounts {
			item := oskeystore.Item{Service: svc, Account: a}
			if !errors.Is(oskeystore.Readable(ctx, store, item), oskeystore.ErrDenied) {
				continue
			}
			if err := oskeystore.Reown(ctx, store, item); err != nil {
				fail("re-own "+svc+" item", err)
				continue
			}
			fmt.Fprintf(stdout, "  re-owned %s item\n", svc)
		}
	}
	return errors.Join(failed...)
}

// repairVaultIdentity moves the vault identity into the item macOS protects with the keychain password
// and re-creates one whose password requirement was removed.
func repairVaultIdentity(ctx context.Context, stdout, stderr io.Writer, env llmcontext.Lookup) error {
	n, err := protectIdentities(ctx, stdout, env)
	if n > 0 {
		fmt.Fprintf(stdout, "  protected %d vault identity item(s)\n", n)
	}
	if errors.Is(err, oskeystore.ErrDenied) {
		err = fmt.Errorf("%w; run `keylatch doctor --fix` from Terminal on this Mac, not over SSH", err)
	}
	if err != nil {
		fmt.Fprintf(stderr, "  protect the vault identity: %v\n", err)
	}
	return err
}

// protectIdentities runs protectVaultIdentities and reports every item it deleted or kept; no value is printed.
func protectIdentities(ctx context.Context, stdout io.Writer, env llmcontext.Lookup) (int, error) {
	n, report, err := protectVaultIdentities(ctx, vaultIdentityCheck(env))
	printIdentityReport(stdout, report)
	return n, err
}

func printIdentityReport(stdout io.Writer, report kek.IdentityReport) {
	for _, r := range report.Removed {
		fmt.Fprintf(stdout, "  removed vault identity item %s: %s. Restore the vault identity from a copy you kept: %s\n", r.Account, r.Reason, restoreIdentityDoc)
	}
	for _, r := range report.Kept {
		fmt.Fprintf(stdout, "  kept vault identity item %s: %s\n", r.Account, r.Reason)
	}
}

const restoreIdentityDoc = "docs/backends/file.md#restoring-the-vault-identity"

// vaultIdentityCheck accepts a stored value only when it opens the vault keyring whose reference names the account.
func vaultIdentityCheck(env llmcontext.Lookup) kek.IdentityCheck {
	return func(account string, stored []byte) error {
		vi := kek.VaultIdentity{Path: paths.KeyringIdentityPath(env)}
		ref, ok, err := vi.ReferencedAccount()
		if err != nil {
			return fmt.Errorf("the vault keyring reference cannot be read: %w", err)
		}
		if !ok || ref != account {
			return kek.ErrIdentityOfAnotherVault
		}
		krPath := paths.ResolveKeyringPath(env)
		header, err := keyring.ReadHeader(krPath)
		if err != nil {
			return fmt.Errorf("the vault keyring cannot be read: %w", err)
		}
		identity, err := kek.ParseStoredIdentity(stored)
		if err != nil {
			return kek.RejectedIdentity("its value is not a vault identity")
		}
		defer clear(identity)
		k, err := kek.IdentityKEK(identity, header.Salt)
		if err != nil {
			return fmt.Errorf("the vault key cannot be derived: %w", err)
		}
		defer kek.ZeroKEK(k)
		kr, err := keyring.Open(krPath, k)
		switch {
		case err == nil:
			kr.Zero()
			return nil
		case errors.Is(err, keyring.ErrKEKMismatch):
			return kek.RejectedIdentity("its value does not open the vault keyring")
		}
		return fmt.Errorf("the vault keyring could not be opened: %w", err)
	}
}
