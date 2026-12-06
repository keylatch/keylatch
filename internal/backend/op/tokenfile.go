package op

// tokenfile.go — the service account token from a file, for the container
// image, where it is a Docker secret.
//
// The file is named by Options.TokenFile or KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE.
// It must be a regular file that no other user can write (checkSecretFile),
// checked at Open and again before every read, and it is read for each op
// call so a rotated secret is picked up without a restart. The token reaches
// `op` only through that child's environment, never argv. A token file and
// an OP_SERVICE_ACCOUNT_TOKEN variable together are refused, so it is always
// clear which one is used.

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// EnvTokenFile names the service account token file.
const EnvTokenFile = "KEYLATCH_OP_SERVICE_ACCOUNT_TOKEN_FILE" //nolint:gosec // G101: names a variable, holds no credential

// ErrTokenFile means the service account token file is not usable.
var ErrTokenFile = errors.New("op: service account token file is not usable")

// resolveTokenFile fills opts.TokenFile from the environment and checks it.
func resolveTokenFile(opts *Options) error {
	if opts.TokenFile == "" {
		opts.TokenFile = opts.Env(EnvTokenFile)
	}
	if opts.TokenFile == "" {
		return nil
	}
	if opts.Env("OP_SERVICE_ACCOUNT_TOKEN") != "" {
		return fmt.Errorf("%w: both %s and OP_SERVICE_ACCOUNT_TOKEN are set; keep only one", ErrTokenFile, EnvTokenFile)
	}
	if err := checkSecretFile(opts.TokenFile); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrTokenFile, EnvTokenFile, err)
	}
	return nil
}

// readTokenFile checks path and returns the token without surrounding
// whitespace.
func readTokenFile(path string) (string, error) {
	if err := checkSecretFile(path); err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrTokenFile, EnvTokenFile, err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator-named secret file, checked above
	if err != nil {
		return "", fmt.Errorf("%w: %s: the file cannot be read", ErrTokenFile, EnvTokenFile)
	}
	tok := strings.TrimSpace(string(data))
	clear(data)
	if tok == "" {
		return "", fmt.Errorf("%w: %s: the file is empty", ErrTokenFile, EnvTokenFile)
	}
	return tok, nil
}
