package brokerapi

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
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
	head := fmt.Sprintf("%s is %s and this CLI is %s", name, orUnknown(e.ServerVersion), orUnknown(e.ClientVersion))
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

// isDev reports a build with no release version: empty, "dev", or the
// 0.0.0-devbuild a local build carries.
func isDev(v string) bool {
	v = strings.TrimPrefix(v, "v")
	return v == "" || v == "dev" || strings.HasPrefix(v, "0.0.0-")
}

// Accepts decides whether a server running serverVersion serves a client that
// sent clientVersion and clientProto, and returns the skew to report when it
// does not.
//
// The rule: same protocol revision and the same major.minor product version
// (for 0.x, the second number), so 0.1.x clients talk to a 0.1.y server. A dev
// build has no release number to compare, so it matches any version on either
// side and never locks itself out.
//
// A request with neither a protocol nor a client version is accepted. No build
// that predates versioning was ever distributed, so such a request can only
// come from a local build of this same tree; refusing it would lock those out
// and gain nothing, because an unknown operation or field is refused by the
// normal request checks anyway.
func Accepts(serverVersion, clientVersion string, clientProto int) (Skew, bool) {
	skew := Skew{ServerVersion: serverVersion, ServerProto: ProtocolVersion, ClientVersion: clientVersion, ClientProto: clientProto}
	if clientProto == 0 && clientVersion == "" {
		return skew, true
	}
	if clientProto != ProtocolVersion {
		return skew, false
	}
	if isDev(serverVersion) || isDev(clientVersion) {
		return skew, true
	}
	s, ok1 := parseVersion(serverVersion)
	c, ok2 := parseVersion(clientVersion)
	if !ok1 || !ok2 {
		return skew, true
	}
	return skew, s[0] == c[0] && s[1] == c[1]
}

// Message is the neutral text a server puts in a skew reply, for clients that
// print the reply as it is. A current client builds its own sentence.
func (s Skew) Message() string {
	return fmt.Sprintf("version skew: this server runs keylatch %s (protocol %d) and the client runs %s (protocol %d); upgrade or restart so both run the same version",
		orUnknown(s.ServerVersion), s.ServerProto, orUnknown(s.ClientVersion), s.ClientProto)
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}
