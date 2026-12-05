package bw

// headless.go — log in and unlock without a person, for the container image.
//
// The Bitwarden API key logs the CLI in, but the vault stays locked until the
// master password unlocks it, so a headless gateway needs both. Each one is a
// file (a Docker secret), named by an environment variable or a setting:
//
//	KEYLATCH_BW_CLIENTID_FILE      API key client_id      (client_id_file)
//	KEYLATCH_BW_CLIENTSECRET_FILE  API key client_secret  (client_secret_file)
//	KEYLATCH_BW_PASSWORD_FILE      master password        (password_file)
//
// Invariants:
//   - The files must be regular files that no other user can write
//     (checkSecretFile), checked before every read.
//   - The client id and secret reach `bw login --apikey` only through that
//     child's environment (BW_CLIENTID, BW_CLIENTSECRET), never argv.
//   - The master password is never read by keylatch: `bw unlock` reads it
//     from the file itself (--passwordfile), because the real CLI does not take
//     a password from a pipe when it has no terminal.
//   - The session is kept in memory only. It is never sealed into the session
//     cache, and the cache is not read in this mode.
//   - A call that finds the vault locked (session expired or revoked)
//     unlocks again once and retries.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// Environment variables that name the headless secret files.
const (
	EnvClientIDFile     = "KEYLATCH_BW_CLIENTID_FILE"
	EnvClientSecretFile = "KEYLATCH_BW_CLIENTSECRET_FILE" //nolint:gosec // G101: names a variable, holds no credential
	EnvPasswordFile     = "KEYLATCH_BW_PASSWORD_FILE"     //nolint:gosec // G101: names a variable, holds no credential
)

// ErrHeadlessConfig means the headless secret files are set up incompletely
// or one of them is not safe to read.
var ErrHeadlessConfig = errors.New("bw: headless login is not configured correctly")

// Headless names the files a headless login reads. All three are set, or none.
type Headless struct {
	ClientIDFile     string
	ClientSecretFile string
	PasswordFile     string
}

// Enabled reports whether any headless file is named.
func (h Headless) Enabled() bool {
	return h.ClientIDFile != "" || h.ClientSecretFile != "" || h.PasswordFile != ""
}

// validate checks that all three files are named and safe to read.
func (h Headless) validate() error {
	named := map[string]string{
		EnvClientIDFile:     h.ClientIDFile,
		EnvClientSecretFile: h.ClientSecretFile,
		EnvPasswordFile:     h.PasswordFile,
	}
	var missing []string
	for _, k := range []string{EnvClientIDFile, EnvClientSecretFile, EnvPasswordFile} {
		if named[k] == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: headless login needs all three secret files; missing %s", ErrHeadlessConfig, strings.Join(missing, ", "))
	}
	for _, k := range []string{EnvClientIDFile, EnvClientSecretFile, EnvPasswordFile} {
		if err := checkSecretFile(named[k]); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrHeadlessConfig, k, err)
		}
	}
	return nil
}

// headlessFromEnv fills the unset fields of h from the environment.
func headlessFromEnv(h Headless, env llmcontext.Lookup) Headless {
	if env == nil {
		return h
	}
	if h.ClientIDFile == "" {
		h.ClientIDFile = env(EnvClientIDFile)
	}
	if h.ClientSecretFile == "" {
		h.ClientSecretFile = env(EnvClientSecretFile)
	}
	if h.PasswordFile == "" {
		h.PasswordFile = env(EnvPasswordFile)
	}
	return h
}

// readSecretFile checks path and returns its content without surrounding
// whitespace. The caller clears the returned slice.
func readSecretFile(path string) ([]byte, error) {
	if err := checkSecretFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path) //nolint:gosec // G304: operator-named secret file, checked above
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	trimmed := []byte(strings.TrimSpace(string(data)))
	clear(data)
	if len(trimmed) == 0 {
		return nil, errors.New("the file is empty")
	}
	return trimmed, nil
}

// bwStatus is the JSON `bw status` prints.
type bwStatus struct {
	Status string `json:"status"`
}

// headlessEnv is the environment every headless bw call gets: never prompt.
var headlessEnv = []string{"BW_NOINTERACTION=true"}

// headlessSession returns the in-memory session, logging in and unlocking
// when there is none or when the current one is stale (the caller saw it
// rejected). Concurrent callers share one unlock.
func (b *BitwardenBackend) headlessSession(ctx context.Context, stale string) (string, error) {
	b.sessMu.Lock()
	defer b.sessMu.Unlock()
	if b.session != "" && b.session != stale {
		return b.session, nil
	}
	b.session = ""
	token, err := b.headlessUnlock(ctx)
	if err != nil {
		return "", err
	}
	b.session = token
	return token, nil
}

// headlessUnlock logs in with the API key when the CLI is not logged in, then
// unlocks with the password file and returns the session.
func (b *BitwardenBackend) headlessUnlock(ctx context.Context) (string, error) {
	h := b.opts.Headless
	if err := h.validate(); err != nil {
		return "", err
	}

	stdout, _, code, err := b.opts.Runner.RunEnv(ctx, b.bin, []string{"status"}, nil, headlessEnv)
	if err != nil {
		return "", fmt.Errorf("bw status: runner error: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("bw status: bw exited %d", code)
	}
	var st bwStatus
	if err := json.Unmarshal(stdout, &st); err != nil {
		return "", fmt.Errorf("bw status: decode: %w", err)
	}

	if st.Status == "unauthenticated" {
		if err := b.headlessLogin(ctx); err != nil {
			return "", err
		}
	}

	out, stderr, code, err := b.opts.Runner.RunEnv(ctx, b.bin,
		[]string{"unlock", "--raw", "--passwordfile", h.PasswordFile}, nil, headlessEnv)
	if err != nil {
		return "", fmt.Errorf("bw unlock: runner error: %w", err)
	}
	if code != 0 {
		lower := strings.ToLower(string(stderr))
		if strings.Contains(lower, "password") {
			return "", fmt.Errorf("%w: bw unlock refused the master password in %s", backend.ErrLocked, EnvPasswordFile)
		}
		return "", fmt.Errorf("%w: bw unlock exited %d", backend.ErrLocked, code)
	}
	token := strings.TrimSpace(string(out))
	clear(out)
	if token == "" {
		return "", fmt.Errorf("%w: bw unlock returned an empty session", backend.ErrLocked)
	}
	return token, nil
}

// headlessLogin points the CLI at the configured server and logs in with the
// API key, passed in the child's environment only.
func (b *BitwardenBackend) headlessLogin(ctx context.Context) error {
	if b.opts.Server != "" {
		_, _, code, err := b.opts.Runner.RunEnv(ctx, b.bin, []string{"config", "server", b.opts.Server}, nil, headlessEnv)
		if err != nil {
			return fmt.Errorf("bw config server: runner error: %w", err)
		}
		if code != 0 {
			return fmt.Errorf("bw config server: bw exited %d", code)
		}
	}
	id, err := readSecretFile(b.opts.Headless.ClientIDFile)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrHeadlessConfig, EnvClientIDFile, err)
	}
	defer clear(id)
	secret, err := readSecretFile(b.opts.Headless.ClientSecretFile)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrHeadlessConfig, EnvClientSecretFile, err)
	}
	defer clear(secret)

	env := append([]string{"BW_CLIENTID=" + string(id), "BW_CLIENTSECRET=" + string(secret)}, headlessEnv...)
	_, stderr, code, err := b.opts.Runner.RunEnv(ctx, b.bin, []string{"login", "--apikey"}, nil, env)
	if err != nil {
		return fmt.Errorf("bw login: runner error: %w", err)
	}
	if code != 0 {
		// Another process logged in between status and login: that is fine.
		if strings.Contains(strings.ToLower(string(stderr)), "already logged in") {
			return nil
		}
		return fmt.Errorf("%w: bw login --apikey was refused (check the API key in %s and %s)", backend.ErrLocked, EnvClientIDFile, EnvClientSecretFile)
	}
	return nil
}

// runHeadless runs a bw command with the in-memory session and unlocks again
// once when the vault turns out to be locked.
func (b *BitwardenBackend) runHeadless(ctx context.Context, args []string, stdin []byte) ([]byte, []byte, int, error) {
	session, err := b.headlessSession(ctx, "")
	if err != nil {
		return nil, nil, -1, err
	}
	stdout, stderr, code, err := b.opts.Runner.RunEnv(ctx, b.bin, args, stdin, []string{"BW_SESSION=" + session})
	if err != nil || code == 0 || !isLocked(string(stderr)) {
		return stdout, stderr, code, err
	}
	session, err = b.headlessSession(ctx, session)
	if err != nil {
		return nil, nil, -1, err
	}
	return b.opts.Runner.RunEnv(ctx, b.bin, args, stdin, []string{"BW_SESSION=" + session})
}
