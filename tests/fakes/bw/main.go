// Command bw is a fake Bitwarden CLI for tests. It answers the subset of `bw`
// commands keylatch runs (status, config server, login --apikey, unlock,
// lock, sync, get/list/create/edit/delete item, list folders and collections)
// from a JSON state file, so the headless login path, the container image and
// the Docker smoke test run without a Bitwarden account or a real secret.
//
// It holds canary values only. It is never shipped in a release image.
//
// Environment:
//
//	FAKE_BW_STATE    state file (required). Created from FAKE_BW_SEED when
//	                 missing; it holds the account, the items and the session.
//	FAKE_BW_SEED     optional JSON seed: {"client_id","client_secret",
//	                 "password","items":[...]} (see seedFile).
//	FAKE_BW_LOG      optional file that gets one line per call with the
//	                 command words only (never stdin, env or flag values).
//
// The account credentials come from BW_CLIENTID and BW_CLIENTSECRET, like the
// real CLI, and the master password from --passwordfile or --passwordenv.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type item struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Type           int             `json:"type"`
	FolderID       *string         `json:"folderId"`
	CollectionIDs  []string        `json:"collectionIds"`
	OrganizationID string          `json:"organizationId,omitempty"`
	Notes          string          `json:"notes,omitempty"`
	Login          json.RawMessage `json:"login,omitempty"`
	Fields         []field         `json:"fields,omitempty"`
	RevisionDate   string          `json:"revisionDate,omitempty"`
}

type field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type state struct {
	Server       string `json:"server"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Password     string `json:"password"`
	LoggedIn     bool   `json:"logged_in"`
	Session      string `json:"session"`
	NextID       int    `json:"next_id"`
	Items        []item `json:"items"`
}

// seedFile is the shape of FAKE_BW_SEED.
type seedFile struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Password     string `json:"password"`
	Items        []item `json:"items"`
}

const defaultServer = "https://vault.bitwarden.com"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	logCall(args)
	path := os.Getenv("FAKE_BW_STATE")
	if path == "" {
		fmt.Fprintln(stderr, "fake bw: FAKE_BW_STATE is not set")
		return 2
	}
	st, err := load(path)
	if err != nil {
		fmt.Fprintf(stderr, "fake bw: %v\n", err)
		return 2
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, "fake bw: no command")
		return 2
	}
	code := dispatch(st, args, stdin, stdout, stderr)
	if err := save(path, st); err != nil {
		fmt.Fprintf(stderr, "fake bw: %v\n", err)
		return 2
	}
	return code
}

func dispatch(st *state, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "--version":
		fmt.Fprintln(stdout, "2026.10.1-fake")
		return 0
	case "status":
		status := "unauthenticated"
		if st.LoggedIn {
			status = "locked"
			if st.Session != "" && os.Getenv("BW_SESSION") == st.Session {
				status = "unlocked"
			}
		}
		_ = json.NewEncoder(stdout).Encode(map[string]string{"serverUrl": st.Server, "status": status})
		return 0
	case "config":
		if len(rest) < 1 || rest[0] != "server" {
			return fail(stderr, "unsupported config command")
		}
		if len(rest) == 1 {
			fmt.Fprintln(stdout, st.Server)
			return 0
		}
		if st.LoggedIn {
			return fail(stderr, "Logout required before server config update.")
		}
		st.Server = rest[1]
		fmt.Fprintln(stdout, "Saved setting `config`.")
		return 0
	case "login":
		if !hasFlag(rest, "--apikey") {
			return fail(stderr, "fake bw supports only login --apikey")
		}
		if st.LoggedIn {
			return fail(stderr, "You are already logged in as fake@example.test.")
		}
		if os.Getenv("BW_CLIENTID") != st.ClientID || os.Getenv("BW_CLIENTSECRET") != st.ClientSecret || st.ClientID == "" {
			return fail(stderr, "client_id or client_secret is incorrect. Try again.")
		}
		st.LoggedIn = true
		fmt.Fprintln(stdout, "You are logged in!")
		return 0
	case "logout":
		st.LoggedIn, st.Session = false, ""
		return 0
	case "unlock":
		if !st.LoggedIn {
			return fail(stderr, "You are not logged in.")
		}
		pw, err := password(rest)
		if err != nil {
			return fail(stderr, err.Error())
		}
		if pw != st.Password {
			return fail(stderr, "Invalid master password.")
		}
		st.Session = newSession()
		if hasFlag(rest, "--raw") {
			fmt.Fprint(stdout, st.Session)
		} else {
			fmt.Fprintf(stdout, "Your vault is now unlocked!\n")
		}
		return 0
	case "lock":
		st.Session = ""
		fmt.Fprintln(stdout, "Your vault is locked.")
		return 0
	case "encode":
		b, _ := io.ReadAll(stdin)
		fmt.Fprint(stdout, base64.StdEncoding.EncodeToString(b))
		return 0
	}

	// Everything below needs an unlocked vault.
	if !st.LoggedIn {
		return fail(stderr, "You are not logged in.")
	}
	if st.Session == "" || os.Getenv("BW_SESSION") != st.Session {
		return fail(stderr, "Vault is locked.")
	}
	switch cmd {
	case "sync":
		fmt.Fprintln(stdout, "Syncing complete.")
		return 0
	case "get":
		if len(rest) < 2 || rest[0] != "item" {
			return fail(stderr, "fake bw supports only get item")
		}
		for _, it := range st.Items {
			if it.ID == rest[1] || it.Name == rest[1] {
				return writeJSON(stdout, it)
			}
		}
		return fail(stderr, "Not found.")
	case "list":
		if len(rest) < 1 {
			return fail(stderr, "list what?")
		}
		switch rest[0] {
		case "items":
			search := flagValue(rest, "--search")
			out := []item{}
			for _, it := range st.Items {
				if search == "" || strings.Contains(strings.ToLower(it.Name), strings.ToLower(search)) || search == "keylatch" {
					out = append(out, it)
				}
			}
			return writeJSON(stdout, out)
		case "folders", "collections", "organizations", "org-collections":
			fmt.Fprintln(stdout, "[]")
			return 0
		}
		return fail(stderr, "unsupported list")
	case "create", "edit":
		if len(rest) < 1 || rest[0] != "item" {
			return fail(stderr, "fake bw supports only item")
		}
		raw, _ := io.ReadAll(stdin)
		body, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return fail(stderr, "Error parsing the encoded request data.")
		}
		var it item
		if err := json.Unmarshal(body, &it); err != nil {
			return fail(stderr, "Error parsing the encoded request data.")
		}
		if cmd == "create" {
			st.NextID++
			it.ID = fmt.Sprintf("fake-%04d", st.NextID)
			st.Items = append(st.Items, it)
			return writeJSON(stdout, it)
		}
		if len(rest) < 2 {
			return fail(stderr, "edit item needs an id")
		}
		for i := range st.Items {
			if st.Items[i].ID == rest[1] {
				it.ID = rest[1]
				st.Items[i] = it
				return writeJSON(stdout, it)
			}
		}
		return fail(stderr, "Not found.")
	case "delete":
		if len(rest) < 2 || rest[0] != "item" {
			return fail(stderr, "fake bw supports only delete item")
		}
		for i := range st.Items {
			if st.Items[i].ID == rest[1] {
				st.Items = append(st.Items[:i], st.Items[i+1:]...)
				return 0
			}
		}
		return fail(stderr, "Not found.")
	}
	return fail(stderr, "unsupported command "+cmd)
}

// password reads the master password the way the real CLI does without a
// terminal: --passwordfile (first line) or --passwordenv.
func password(args []string) (string, error) {
	if p := flagValue(args, "--passwordfile"); p != "" {
		f, err := os.Open(p) //nolint:gosec // G304: test fake reads the path it is told to
		if err != nil {
			return "", errors.New("could not read the password file")
		}
		defer f.Close() //nolint:errcheck // read-only
		line, _ := bufio.NewReader(f).ReadString('\n')
		return strings.TrimRight(line, "\r\n"), nil
	}
	if e := flagValue(args, "--passwordenv"); e != "" {
		return os.Getenv(e), nil
	}
	return "", errors.New("Master password is required.") //nolint:staticcheck // ST1005: real bw wording
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// flagValue returns the value of --name=value or --name value.
func flagValue(args []string, name string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func fail(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, msg)
	return 1
}

func writeJSON(w io.Writer, v any) int {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return 2
	}
	return 0
}

func newSession() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "fake-session-" + hex.EncodeToString(b)
}

// logCall records the command words, never values: anything after the
// first flag, and every argument of create/edit, is dropped.
func logCall(args []string) {
	p := os.Getenv("FAKE_BW_LOG")
	if p == "" {
		return
	}
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			words = append(words, strings.SplitN(a, "=", 2)[0])
			continue
		}
		if len(words) >= 2 {
			break
		}
		words = append(words, a)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // G304: test fake log path
	if err != nil {
		return
	}
	defer f.Close() //nolint:errcheck // best-effort log
	fmt.Fprintln(f, strings.Join(words, " "))
}

func load(path string) (*state, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: test fake state path
	if errors.Is(err, os.ErrNotExist) {
		st := &state{Server: defaultServer}
		if seed := os.Getenv("FAKE_BW_SEED"); seed != "" {
			raw, err := os.ReadFile(seed) //nolint:gosec // G304: test fake seed path
			if err != nil {
				return nil, fmt.Errorf("read seed: %w", err)
			}
			var s seedFile
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("parse seed: %w", err)
			}
			st.ClientID, st.ClientSecret, st.Password, st.Items = s.ClientID, s.ClientSecret, s.Password, s.Items
		}
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	return &st, nil
}

func save(path string, st *state) error {
	data, err := json.Marshal(st) //nolint:gosec // G117: the fake persists its canary account on purpose
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
