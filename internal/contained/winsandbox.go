package contained

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/keylatch/keylatch/internal/redactor"
)

// The broker's service and the sandbox helper, the on-demand system service
// that starts each run as the user it is for, speak newline-terminated JSON
// frames over the helper's pipe. The first frame is the broker's request. It
// names, as handle values in the broker's own process, the run's standard
// streams and the pipe of the user the run is for; the helper duplicates them
// from the broker and takes who the user is from that pipe's client process
// itself, never from the request. The helper answers with events, the broker
// with controls, and the run lasts as long as the connection does.
const (
	// sandboxVersion is the protocol the broker and the helper speak.
	sandboxVersion = 1
	// maxSandboxFrame bounds a frame: an environment of placeholders and paths.
	maxSandboxFrame = 1 << 20

	// maxSandboxRuns and maxSandboxRunsPerUser bound the sandboxes at once, in
	// all and for one account.
	maxSandboxRuns        = 64
	maxSandboxRunsPerUser = 8

	// mediumIntegrity is the integrity level of an ordinary, unelevated token; a run
	// never starts above it.
	mediumIntegrity = 0x2000
)

const (
	sidAdministrators = "S-1-5-32-544"
	sidService        = "S-1-5-6"
	sidLocalSystem    = "S-1-5-18"
)

// sandboxRequest is the first frame of a connection.
type sandboxRequest struct {
	V    int  `json:"v"`
	Spec Spec `json:"spec"`
	// User is the SID of the account the broker verified for the user's
	// connection. The helper reads the account from the connection itself and
	// refuses the run when it is another.
	User string `json:"user"`
	// Container names the AppContainer profile of the run. The broker chooses
	// it so it can grant the container's SID the run's private directories.
	Container string `json:"container"`
	// Stdin, Stdout and Stderr are the child's ends of its standard streams.
	Stdin  uint64 `json:"stdin"`
	Stdout uint64 `json:"stdout"`
	Stderr uint64 `json:"stderr"`
	// Caller is the broker's end of the pipe the user's command connected on,
	// and Accepted the time (a FILETIME count) the broker accepted it. The
	// user's process was created before then.
	Caller   uint64 `json:"caller"`
	Accepted uint64 `json:"accepted"`
}

// sandboxEvent is what the helper reports: that the run started, how it ended,
// or why it could not.
type sandboxEvent struct {
	Started bool   `json:"started,omitempty"`
	Exit    *int   `json:"exit,omitempty"`
	Error   string `json:"error,omitempty"`
	// Scan is the report of the scan of the project the request asked for, sent
	// before the exit.
	Scan *redactor.LeadReport `json:"scan,omitempty"`
}

// sandboxControl is what the broker tells a running sandbox.
type sandboxControl struct {
	Signal int `json:"signal,omitempty"`
}

var containerName = regexp.MustCompile(`^keylatch\.contained\.[0-9a-f]{16}\.[0-9a-f]{12}$`)

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

// check refuses a request the helper does not serve. What the helper chooses
// itself (the private directories, the egress, the decoy files) is not the
// broker's to set, and a path is absolute and clean as written.
func (r *sandboxRequest) check() error {
	s := &r.Spec
	switch {
	case r.V != sandboxVersion:
		return fmt.Errorf("protocol version %d is not served", r.V)
	case len(s.Argv) == 0 || s.Argv[0] == "":
		return errors.New("a command is required")
	case s.RootDir != "" || s.EgressDir != "" || s.EgressFD != 0 || s.Home != "" || len(s.Honey) > 0 || s.TTY != nil || s.AllowIOUring:
		return errors.New("the broker prepares the run's directories and egress, and a terminal run has no sandbox here")
	case len(s.ReadWrite) > 0:
		return errors.New("a run started by the broker is given no extra writable path")
	case !containerName.MatchString(r.Container):
		return errors.New("the AppContainer name is not one the broker makes")
	case r.User == "":
		return errors.New("the account the run is for is required")
	case r.Stdin == 0 || r.Stdout == 0 || r.Stderr == 0 || r.Caller == 0 || r.Accepted == 0:
		return errors.New("a start request carries three streams, the caller's pipe and when it connected")
	case !cleanAbs(s.Project):
		return errors.New("the project must be a clean absolute path")
	case s.Scan != nil && s.Scan.Valid() != nil:
		return fmt.Errorf("the scan of the project: %w", s.Scan.Valid())
	case s.Limits.MemoryBytes < 0 || s.Limits.PIDs < 0 || s.Limits.CPUPercent < 0:
		return errors.New("a limit cannot be negative")
	}
	for _, a := range s.Argv {
		if strings.ContainsRune(a, 0) {
			return errors.New("argv contains a NUL byte")
		}
	}
	for _, e := range s.Env {
		if name, _, ok := strings.Cut(e, "="); !ok || name == "" || strings.ContainsRune(e, 0) {
			return fmt.Errorf("malformed environment entry %q", name)
		}
	}
	for _, p := range append(append([]string{s.Dir}, s.ReadOnly...), s.ReadWrite...) {
		if p != "" && !cleanAbs(p) {
			return fmt.Errorf("%q must be a clean absolute path", p)
		}
	}
	for _, p := range append([]int{s.ProxyPort}, s.ConnectPorts...) {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d is out of range", p)
		}
	}
	return nil
}

// tokenFacts is what the helper reads of the token it was given.
type tokenFacts struct {
	User string
	// Groups are the SIDs of the enabled groups that grant access.
	Groups []string
	// Elevated is set for the full token of an administrator who approved the
	// elevation.
	Elevated     bool
	Integrity    uint32
	AppContainer bool
}

// refuseToken says why a run may not start with a token, or "" when it may. The
// token is the user's own, as given: an unelevated one at medium integrity of
// the account the broker verified. The system, services and administrators are
// never users a run starts as, and a token that is already confined is not the
// user's own.
func refuseToken(f tokenFacts, want string, isUser func(sid string) bool) string {
	switch {
	case f.User != want:
		return "the process's account is not the one the broker verified for the connection"
	case !isUser(f.User):
		return "a contained run starts only as a user account, not as the system, a service or a built-in account"
	case f.Elevated:
		return "the process runs elevated; start the command without elevation"
	case slices.ContainsFunc(f.Groups, func(g string) bool { return g == sidAdministrators || g == sidService || g == sidLocalSystem }):
		return "a contained run never starts as an administrator or a service"
	case f.Integrity > mediumIntegrity:
		return "the process runs above medium integrity"
	case f.AppContainer:
		return "the process is already in an AppContainer"
	}
	return ""
}

func writeSandboxFrame(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) >= maxSandboxFrame {
		return errors.New("contained: frame is larger than the protocol allows")
	}
	_, err = w.Write(append(body, '\n'))
	return err
}

func newSandboxReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, maxSandboxFrame) }

// readSandboxFrame reads one frame into v, refusing one over the limit, an
// unknown field and anything after the object.
func readSandboxFrame(r *bufio.Reader, v any) error {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return errors.New("contained: frame is larger than the protocol allows")
	}
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("contained: malformed frame: %w", err)
	}
	if dec.More() {
		return errors.New("contained: malformed frame: trailing data")
	}
	return nil
}

// admission counts the runs under way, in all and per account.
type admission struct {
	mu    sync.Mutex
	total int
	per   map[string]int
}

// admit counts a run of user in and returns what releases it, or a reason when
// too many are under way.
func (a *admission) admit(user string) (release func(), why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.per == nil {
		a.per = map[string]int{}
	}
	if a.total >= maxSandboxRuns {
		return nil, "too many runs at once"
	}
	if a.per[user] >= maxSandboxRunsPerUser {
		return nil, fmt.Sprintf("%s already has %d runs", user, maxSandboxRunsPerUser)
	}
	a.total++
	a.per[user]++
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.total--
		if a.per[user]--; a.per[user] == 0 {
			delete(a.per, user)
		}
	}, ""
}
