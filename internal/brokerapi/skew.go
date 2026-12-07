package brokerapi

import (
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"
)

// ProtocolVersion is the wire protocol revision this build speaks. It changes
// only when a request or reply changes in a way the minor-version rule cannot
// cover, so two builds of one minor always share it.
const ProtocolVersion = 1

// CodeVersionSkew answers a request from a client this server does not accept.
const CodeVersionSkew = "version_skew"

// Skew is what a version-skew reply carries: both ends' product and protocol
// versions.
type Skew struct {
	ServerVersion string `json:"server_version"`
	ServerProto   int    `json:"server_proto"`
	ClientVersion string `json:"client_version"`
	ClientProto   int    `json:"client_proto"`
}

// Target names the server a skew error is about.
type Target int

const (
	// TargetBroker is the system broker.
	TargetBroker Target = iota
	// TargetDaemon is the per-user keylatchd.
	TargetDaemon
)

// SkewError is the client's view of a version-skew reply. Its message is the
// sentence shown to the user.
type SkewError struct {
	Skew
	Target Target
	// GOOS selects the broker upgrade instruction; empty means this build's.
	GOOS string
}

func (e *SkewError) Error() string {
	name := "keylatchd"
	if e.Target == TargetBroker {
		name = "the system broker"
	}
	srv := orUnknown(e.ServerVersion)
	if e.ClientVersion == "" {
		return fmt.Sprintf("%s is %s and this CLI is older and does not report its version: upgrade keylatch so the CLI matches it", name, srv)
	}
	head := fmt.Sprintf("%s is %s and this CLI is %s", name, srv, orUnknown(e.ClientVersion))
	if e.serverNewer() {
		return head + ": upgrade the CLI to match it"
	}
	if e.Target == TargetDaemon {
		return head + ": restart keylatchd so it runs the same version as the CLI (stop it and start it again), or upgrade keylatchd"
	}
	goos := e.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "windows" {
		return head + ": upgrade the broker with `keylatch broker upgrade`, run from an elevated (administrator) terminal"
	}
	return head + ": upgrade the broker with `sudo keylatch broker upgrade`"
}

// serverNewer reports whether the server's version is above the client's.
// When the versions do not order (a dev build, an unknown server), it is the
// server that must change.
func (e *SkewError) serverNewer() bool {
	s, ok1 := parseVersion(e.ServerVersion)
	c, ok2 := parseVersion(e.ClientVersion)
	if !ok1 || !ok2 {
		return false
	}
	for i := range s {
		if s[i] != c[i] {
			return s[i] > c[i]
		}
	}
	return e.ServerProto > e.ClientProto
}

// Err returns the skew error for a skew reply to a request sent to target.
func (s Skew) Err(target Target) *SkewError { return &SkewError{Skew: s, Target: target} }

// OldServerSkew reports whether a bad_request message is an older server
// refusing the version field it does not know.
func OldServerSkew(message string) bool {
	return strings.Contains(message, `unknown field "proto"`)
}

// parseVersion reads major.minor.patch from a product version, ignoring a
// leading v and any pre-release or build suffix.
func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	if isDev(v) {
		return out, false
	}
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// isDev reports a build with no release version: empty, "dev", the
// "0.0.0-devbuild" a local build carries, or the Go pseudo-version
// 0.0.0-<yyyymmddhhmmss>-<12 hex> (optionally +dirty) that `go build` stamps
// on a checkout with no release tag behind it. Nothing else gets the
// wildcard: a version that is neither a release number nor one of these is
// skew.
func isDev(v string) bool {
	v = strings.TrimPrefix(v, "v")
	switch v {
	case "", "dev", "0.0.0-devbuild":
		return true
	}
	return untaggedPseudoVersion.MatchString(v)
}

// untaggedPseudoVersion matches the pseudo-version Go gives a module with no
// tag in its history.
var untaggedPseudoVersion = regexp.MustCompile(`^0\.0\.0-[0-9]{14}-[0-9a-f]{12}(\+dirty)?$`)

// Accepts decides whether a server running serverVersion serves a client that
// sent clientVersion and clientProto, and returns the skew to report when it
// does not.
//
// The rule: same protocol revision and the same major.minor product version
// (for 0.x, the second number), so 0.1.x clients talk to a 0.1.y server. A dev
// build has no release number to compare, so it matches any version on either
// side and never locks itself out. A version that is neither a release number
// nor a dev marker is skew.
//
// A request that carries no protocol or no client version comes from a build
// that predates versioning, and releases of those exist. A release server
// answers it with skew, whose reply old clients print as it is. A dev server
// serves it, so local builds of this tree keep working together.
//
// The client's version is what the client says it is: it tells a server which
// protocol to expect and is not a security control.
func Accepts(serverVersion, clientVersion string, clientProto int) (Skew, bool) {
	skew := Skew{ServerVersion: serverVersion, ServerProto: ProtocolVersion, ClientVersion: clientVersion, ClientProto: clientProto}
	if clientProto != 0 && clientProto != ProtocolVersion {
		return skew, false
	}
	if clientProto == 0 || clientVersion == "" {
		return skew, isDev(serverVersion)
	}
	if isDev(serverVersion) || isDev(clientVersion) {
		return skew, true
	}
	s, ok1 := parseVersion(serverVersion)
	c, ok2 := parseVersion(clientVersion)
	if !ok1 || !ok2 {
		return skew, false
	}
	return skew, s[0] == c[0] && s[1] == c[1]
}

// IsDev reports whether v is a dev build's version.
func IsDev(v string) bool { return isDev(v) }

// orUnknown makes a version string safe to print: control characters are
// dropped and the length is capped, because the other end chose the text.
func orUnknown(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, v)
	if r := []rune(v); len(r) > maxVersionText {
		v = string(r[:maxVersionText])
	}
	if v == "" {
		return "unknown"
	}
	return v
}

const maxVersionText = 64
