package cli

// keyring_cmd.go implements the keyring management CLI commands.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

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

// buildKEK constructs a KEK from a spec string.
// For the passphrase spec, the salt is loaded from the existing keyring file.
// Use buildKEKWithSalt when the salt is already known (e.g. during init).
func buildKEK(ctx context.Context, spec string) (filebe.KEK, error) {
	if spec == "passphrase" || spec == "" {
		// Load the keyring file to obtain the persisted salt.
		krPath := paths.ResolveKeyringPath(os.Getenv)
		data, err := os.ReadFile(krPath)
		if err != nil {
			return nil, fmt.Errorf("passphrase KEK: read keyring for salt: %w", err)
		}
		var kf keyring.KeyringFile
		if err := json.Unmarshal(data, &kf); err != nil {
			return nil, fmt.Errorf("passphrase KEK: parse keyring: %w", err)
		}
		if len(kf.Salt) == 0 {
			return nil, fmt.Errorf("passphrase KEK: keyring file missing salt")
		}
		return buildKEKWithSalt(ctx, spec, kf.Salt)
	}
	return buildKEKWithSalt(ctx, spec, nil)
}

// buildKEKWithSalt constructs a KEK from a spec string using an explicit salt.
// salt is only used for the "passphrase" spec; other specs ignore it.
// Supported specs: "passphrase", "keychain", "op:<vault>/<item>/<field>",
// "bw:<id>/<field>", "age-env".
//
// The KEYLATCH_PASSPHRASE env-var read path is deleted. Passphrase
// input is accepted only via TTY (interactive prompt) or stdin pipe (@-).
// No code in this function reads KEYLATCH_PASSPHRASE.
func buildKEKWithSalt(_ context.Context, spec string, salt []byte) (filebe.KEK, error) {
	switch {
	case spec == "passphrase" || spec == "":
		// KEYLATCH_PASSPHRASE env var is NOT read here.
		// Passphrase must come from TTY or stdin pipe — read from os.Stdin.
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
		k, err := filebe.PassphraseKEK(pass, salt, argon2.Recommended2026)
		if err != nil {
			return nil, err
		}
		return k, nil
	case spec == "keychain":
		return filebe.KeychainKEK("keylatch-dek")
	case spec == "age-env":
		if len(salt) == 0 {
			// Fall back to loading from the keyring file.
			krPath := paths.ResolveKeyringPath(os.Getenv)
			data, err := os.ReadFile(krPath)
			if err != nil {
				return nil, fmt.Errorf("age-env: read keyring for salt: %w", err)
			}
			var kf keyring.KeyringFile
			if err := json.Unmarshal(data, &kf); err != nil {
				return nil, fmt.Errorf("age-env: parse keyring: %w", err)
			}
			salt = kf.Salt
		}
		return filebe.EnvAgeIdentityKEK(salt)
	case strings.HasPrefix(spec, "op:"):
		// parse "op:<vault>/<item>/<field>"
		parts := strings.SplitN(strings.TrimPrefix(spec, "op:"), "/", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("op KEK spec must be op:<vault>/<item>/<field>")
		}
		return filebe.OPKEK(parts[0], parts[1], parts[2])
	case strings.HasPrefix(spec, "bw:"):
		// parse "bw:<itemID>/<field>"
		parts := strings.SplitN(strings.TrimPrefix(spec, "bw:"), "/", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("bw KEK spec must be bw:<itemID>/<field>")
		}
		return filebe.BWKEK(parts[0], parts[1])
	default:
		return nil, fmt.Errorf("unsupported KEK spec: %q", spec)
	}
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
	}
	// Try the bootstrap vault identity (OS keyring or plaintext file).
	vi := filebe.VaultIdentity{Path: paths.KeyringIdentityPath(os.Getenv), Store: filebe.DefaultIdentityStore()}
	if len(kf.Salt) > 0 {
		if k, kekErr := vi.KEK(kf.Salt); kekErr == nil {
			if kr, openErr := keyring.Open(krPath, k); openErr == nil {
				return kr, k, krPath, nil
			}
		}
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
