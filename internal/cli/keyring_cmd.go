package cli

// keyring_cmd.go implements the keyring management CLI commands.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/keylatch/keylatch/internal/backend/file"
	"github.com/keylatch/keylatch/internal/crypto/argon2"
	filebe "github.com/keylatch/keylatch/internal/crypto/kek"
	"github.com/keylatch/keylatch/internal/crypto/keyring"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/spf13/cobra"
)

// newKeyringRotateTermCmd implements `keylatch config keys rotate`.
func newKeyringRotateTermCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rotate-term",
		Short: "Rotate to a new DEK term",
		RunE: func(cmd *cobra.Command, args []string) error {
			kr, k, krPath, err := openKeyringFromEnv()
			if err != nil {
				return fmt.Errorf("rotate-term: %w", err)
			}
			defer kr.Zero()
			_ = krPath

			newTerm, err := kr.RotateTerm(k)
			if err != nil {
				return fmt.Errorf("rotate-term: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "rotated to term %d\n", newTerm)
			return nil
		},
	}
}

// buildKEKWithSalt constructs the passphrase KEK for a keyring whose salt is
// known. The only spec is "passphrase" (or empty).
//
// The KEYLATCH_PASSPHRASE env-var read path is deleted. Passphrase
// input is accepted only via TTY (interactive prompt) or stdin pipe.
// No code in this function reads KEYLATCH_PASSPHRASE.
func buildKEKWithSalt(_ context.Context, spec string, salt []byte) (filebe.KEK, error) {
	if spec != "passphrase" && spec != "" {
		return nil, fmt.Errorf("unsupported KEK spec: %q", spec)
	}
	pass, err := readPassphrase()
	if err != nil {
		return nil, fmt.Errorf("passphrase KEK: read passphrase: %w", err)
	}
	if len(pass) == 0 {
		return nil, fmt.Errorf("passphrase KEK: empty passphrase")
	}
	if len(salt) == 0 {
		return nil, fmt.Errorf("passphrase KEK: salt must not be empty")
	}
	return filebe.PassphraseKEK(pass, salt, argon2.Recommended2026)
}

// readPassphrase reads a passphrase from a TTY (masked) or any non-TTY stdin
// source (anonymous pipe, named FIFO, file redirect, char device).
//
// KEYLATCH_PASSPHRASE env var is not used. If stdin is a TTY,
// term.ReadPassword is used for masked input. Otherwise, io.ReadAll reads the
// passphrase from whatever is connected to stdin — os.ModeNamedPipe is NOT
// used because it only detects named FIFOs and misses anonymous pipes (e.g.
// `echo "pass" | cmd`), breaking CI automation.
//
// If the result is empty (e.g. /dev/null or a closed pipe), a UsageError is
// returned so the caller gets a clear rejection rather than a silent empty
// passphrase attempt.
func readPassphrase() ([]byte, error) {
	fd := int(os.Stdin.Fd())

	// Branch 1: stdin is a TTY — use term.ReadPassword for masked input.
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Passphrase: ")
		pass, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr) // newline after masked input
		if err != nil {
			return nil, fmt.Errorf("read passphrase from TTY: %w", err)
		}
		return bytes.TrimRight(pass, "\r\n"), nil
	}

	// Branch 2: stdin is not a TTY (anonymous pipe, named FIFO, file redirect,
	// /dev/null, etc.) — read whatever is there and validate it is non-empty.
	// Using io.ReadAll instead of os.ModeNamedPipe because ModeNamedPipe only
	// matches named FIFOs and silently misses anonymous pipes on Linux.
	pass, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("read passphrase from stdin: %w", err)
	}
	pass = bytes.TrimRight(pass, "\r\n")
	if len(pass) == 0 {
		// KEYLATCH_PASSPHRASE env var is not accepted.
		return nil, NewUsageError(
			"passphrase requires a TTY (for masked input) or stdin pipe with a non-empty passphrase. KEYLATCH_PASSPHRASE is not supported.",
		)
	}
	return pass, nil
}

// sealedKeyDoc names the section that shows how to run a command with a vault
// key that only the gateway service holds.
const sealedKeyDoc = "docs/gateway-service.md#run-a-command-with-the-sealed-key"

// openKeyringFromEnv opens the keyring paths.ResolveKeyringPath selects.
func openKeyringFromEnv() (*keyring.Keyring, filebe.KEK, string, error) {
	return openKeyringAt(paths.ResolveKeyringPath(os.Getenv), true)
}

// openKeyringAt opens the keyring at krPath. It tries, without user
// interaction, the KEK the file backend uses and then the bootstrap age
// identity, so audit works right after bootstrap or setup; manually
// initialised keyrings fall back to the passphrase prompt when interactive
// is set.
func openKeyringAt(krPath string, interactive bool) (*keyring.Keyring, filebe.KEK, string, error) {
	data, err := os.ReadFile(krPath) //nolint:gosec // G304: krPath is the resolved keyring path
	if err != nil {
		return nil, nil, "", fmt.Errorf("open keyring %q: %w", krPath, err)
	}
	var kf keyringFileForSalt
	if jsonErr := json.Unmarshal(data, &kf); jsonErr != nil || len(kf.Salt) == 0 {
		kf.Salt = nil
	}

	if k, kekErr := file.LoadKeyringKEK(krPath); kekErr == nil {
		if kr, openErr := keyring.Open(krPath, k); openErr == nil {
			return kr, k, krPath, nil
		}
		filebe.ZeroKEK(k)
	}
	// Try the bootstrap vault identity (OS keyring or plaintext file).
	vi := filebe.VaultIdentity{Path: paths.KeyringIdentityPath(os.Getenv), Store: filebe.DefaultIdentityStore()}
	if len(kf.Salt) > 0 {
		if k, kekErr := vi.KEK(kf.Salt); kekErr == nil {
			if kr, openErr := keyring.Open(krPath, k); openErr == nil {
				return kr, k, krPath, nil
			}
			filebe.ZeroKEK(k)
		}
	}

	// Only a passphrase-wrapped keyring has a passphrase to ask for. A key
	// sealed for the gateway service (age-env, held by the unit) has none.
	if kekType, typeErr := file.KeyringKEKType(krPath); typeErr == nil && kekType != "" && kekType != "passphrase" {
		if kekType == "age-env" {
			return nil, nil, "", fmt.Errorf("open keyring %q: the vault key is not available to this process (KEK type age-env): when it is sealed for the gateway service, run the command with the service credential, see %s", krPath, sealedKeyDoc)
		}
		return nil, nil, "", fmt.Errorf("open keyring %q: the vault key is not available to this process (KEK type %s)", krPath, kekType)
	}
	if !interactive || len(kf.Salt) == 0 {
		return nil, nil, "", fmt.Errorf("open keyring %q: no KEK available without a passphrase", krPath)
	}
	k, err := buildKEKWithSalt(context.Background(), "passphrase", kf.Salt)
	if err != nil {
		return nil, nil, "", err
	}
	kr, err := keyring.Open(krPath, k)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open keyring %q: %w", krPath, err)
	}
	return kr, k, krPath, nil
}

// keyringFileForSalt is a minimal struct for reading just the Salt field
// from a keyring.json without importing the full keyring package.
type keyringFileForSalt struct {
	Salt []byte `json:"salt"`
}
