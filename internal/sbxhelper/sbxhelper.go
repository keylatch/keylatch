// Package sbxhelper is the host side of giving a Docker Sandbox a GitHub pass.
// The sandbox tool runs a helper on the host and uses what it prints. The
// helper here asks the local gateway for a one-hour GitHub token for the one
// repository a person approved, and prints only that token. It does not mint
// anything itself: the gateway decides, with the token limit signed into the
// gateway token the person approved.
package sbxhelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	// GrantFile is the file in a sandbox's folder that holds its gateway token
	// and repository.
	GrantFile = "grant.json"
	// HelperFile is the script the sandbox tool runs.
	HelperFile = "github-helper"

	mintPath     = "/mint/github"
	maxReply     = 64 << 10
	fetchTimeout = 15 * time.Second
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// safePathRE is what a helper path may hold. The sandbox tool runs the
// command through a shell, so anything else would need quoting it may not
// understand.
var safePathRE = regexp.MustCompile(`^/[A-Za-z0-9_./+@%-]+$`)

// ValidName reports whether name can be a sandbox folder name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Dir is the private folder of one sandbox under the configuration folder.
func Dir(configDir, name string) string { return filepath.Join(configDir, "sbx", name) }

// Grant is what the helper needs: the gateway token and the one repository
// it was approved for. The file is private; the token in it is a gateway
// token, which can mint only for that repository.
type Grant struct {
	Repository string `json:"repository"`
	Token      string `json:"token"`
}

// Kind says what a Failure needs.
type Kind int

// The kinds of failure.
const (
	// KindOther needs a look with keylatch doctor.
	KindOther Kind = iota
	// KindPass means the sandbox needs a new pass: it is missing, damaged,
	// expired or revoked.
	KindPass
	// KindGateway means the gateway is not running or not reachable here.
	KindGateway
	// KindPolicy means the gateway refused or does not serve the request.
	KindPolicy
)

// Failure is why the helper printed nothing. Its text is safe to show: it
// holds no token, no reply from the gateway and no path.
type Failure struct {
	Kind   Kind
	Reason string
}

func (f *Failure) Error() string { return f.Reason }

func fail(kind Kind, format string, a ...any) error {
	return &Failure{Kind: kind, Reason: fmt.Sprintf(format, a...)}
}

// Write stores the grant and the helper script in dir (created private) and
// returns the script's path. The script holds no secret: it only runs binary
// with the folder to read.
func Write(dir string, g Grant, binary string) (string, error) {
	if !safePathRE.MatchString(dir) || !safePathRE.MatchString(binary) {
		return "", errors.New("sbxhelper: the configuration folder and the keylatch program need absolute paths of plain characters")
	}
	if g.Token == "" || g.Repository == "" {
		return "", errors.New("sbxhelper: a grant needs a token and a repository")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a private directory needs the owner execute bit
		return "", err
	}
	body, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(dir, GrantFile), body, 0o600); err != nil {
		return "", err
	}
	script := "#!/bin/sh\n# Written by keylatch. It holds no secret.\nexec " + binary + " sbx-credential " + dir + "\n"
	helper := filepath.Join(dir, HelperFile)
	if err := writeFile(helper, []byte(script), 0o700); err != nil {
		return "", err
	}
	return helper, nil
}

// Remove deletes the sandbox's folder.
func Remove(dir string) error { return os.RemoveAll(dir) }

func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Read loads the grant in dir. The file must be a plain private file, so a
// token another user could read is never used.
func Read(dir, name string) (Grant, error) {
	var g Grant
	path := filepath.Join(dir, GrantFile)
	info, err := os.Lstat(path)
	if err != nil {
		return g, fail(KindPass, "There is no GitHub pass for %q. Run: keylatch setup sbx %s", name, name)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return g, fail(KindPass, "The GitHub pass file for %q is not private. Run: keylatch setup sbx %s", name, name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return g, fail(KindPass, "The GitHub pass for %q cannot be read. Run: keylatch setup sbx %s", name, name)
	}
	defer clear(data)
	if err := json.Unmarshal(data, &g); err != nil || g.Token == "" || g.Repository == "" {
		return Grant{}, fail(KindPass, "The GitHub pass for %q is damaged. Run: keylatch setup sbx %s", name, name)
	}
	return g, nil
}

// Endpoint turns a gateway listen address into the mint URL. Only a loopback
// address is used, so the gateway token never leaves this computer.
func Endpoint(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return "", fail(KindGateway, "The gateway address is not usable. Run: keylatch gateway status")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fail(KindGateway, "The gateway does not listen on this computer's loopback address, so Docker Sandboxes cannot use it. Run: keylatch gateway status")
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: mintPath}
	return u.String(), nil
}

// Fetch asks the gateway at endpoint for a GitHub token for the grant's
// repository and returns it. client may be nil. A failure is a *Failure that
// says what to run; nothing the gateway sent back is repeated in it.
func Fetch(ctx context.Context, client *http.Client, endpoint, name string, g Grant) (string, error) {
	if client == nil {
		client = &http.Client{
			Timeout:       fetchTimeout,
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	body, err := json.Marshal(map[string]string{"repository": g.Repository})
	if err != nil {
		return "", fail(KindOther, "The request could not be built. Run: keylatch doctor")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return "", fail(KindGateway, "The gateway address is not usable. Run: keylatch gateway status")
	}
	if err := checkListener(endpoint); err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fail(KindGateway, "The Keylatch gateway is not running. Run: keylatch gateway up")
	}
	defer resp.Body.Close() //nolint:errcheck // read-only body
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	defer clear(raw)
	if err != nil {
		return "", fail(KindOther, "The gateway did not answer. Run: keylatch doctor")
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusUnauthorized && errorCode(raw) != "token_invalid" && errorCode(raw) != "missing_token":
		return "", fail(KindOther, "The gateway cannot use its GitHub connection. Run: keylatch doctor")
	case resp.StatusCode == http.StatusUnauthorized:
		return "", fail(KindPass, "The GitHub pass for %q ran out or was revoked: it lasts one hour without use. Run: keylatch setup sbx %s", name, name)
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusNotFound:
		return "", fail(KindPolicy, "The gateway's GitHub policy does not let %q mint for %s. Run: keylatch gateway status", name, g.Repository)
	default:
		return "", fail(KindOther, "The gateway could not get a GitHub token. Run: keylatch doctor")
	}
	var reply struct {
		Token      string `json:"token"`
		Repository string `json:"repository"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || reply.Token == "" || !strings.EqualFold(reply.Repository, g.Repository) || strings.IndexFunc(reply.Token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", fail(KindOther, "The gateway's answer was not a GitHub token for %s. Run: keylatch doctor", g.Repository)
	}
	return reply.Token, nil
}

// Command is the text given to the sandbox tool as the helper command: the
// script's path, which must be absolute and plain.
func Command(helper string) (string, error) {
	if !safePathRE.MatchString(helper) {
		return "", errors.New("sbxhelper: the helper path must be absolute and hold only letters, digits and ._-/+@%")
	}
	return helper, nil
}

// errorCode is the machine-readable code of a gateway error reply, or "".
func errorCode(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	return e.Error
}

// checkListener refuses to send the gateway token to a port that another user
// listens on, which could happen while the gateway is down and someone else
// takes its port. It can tell only on Linux; elsewhere the token goes to
// whatever listens on the loopback address.
func checkListener(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	for _, uid := range listenerUIDs(u.Hostname(), u.Port()) {
		if uid != os.Getuid() {
			return fail(KindGateway, "Another user is listening on the gateway's port, so no token was sent. Run: keylatch gateway status")
		}
	}
	return nil
}
