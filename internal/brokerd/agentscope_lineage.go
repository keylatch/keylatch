package brokerd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"time"
)

// The Endpoint Security extension of the desktop app follows fork, exec and
// exit for the whole machine and answers one question: does this process
// descend from that one? Its answer does not depend on the parent pointers a
// process leaves behind, so a double fork cannot hide a child from it. The
// extension ships only in a signed desktop build that carries it; everywhere
// else the broker keeps reading public process ancestry, as it always did.

const (
	// endpointSecurityID is the bundle identifier the extension is signed with.
	endpointSecurityID = "com.keylatch.app.endpointsecurity"
	// endpointSecurityServiceSuffix follows the team ID in the extension's Mach
	// service name, which the system requires to start with the team.
	endpointSecurityServiceSuffix = ".dev.keylatch.endpointsecurity"

	// lineageTimeout bounds one question to the extension.
	lineageTimeout = 2 * time.Second
	// lineageAbsentRetry is how long an absent extension is left alone. A
	// classification must not pay for a lookup that will fail every time.
	lineageAbsentRetry = 30 * time.Second
	// lineageFaultRetry is how long an extension that failed its code
	// requirement, or did not answer, is left alone. It is also the longest
	// interval between two log lines about it.
	lineageFaultRetry = time.Minute
)

var (
	// errLineageAbsent means the extension's Mach service is not there: the
	// extension is not installed, not approved, or not running.
	errLineageAbsent = errors.New("brokerd: the Endpoint Security extension is not running")
	// errLineagePeer means something answers on the extension's Mach service
	// but is not signed as the extension, so it is not trusted.
	errLineagePeer = errors.New("brokerd: the process answering as the Endpoint Security extension does not satisfy its code requirement")
)

var teamIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// endpointSecurityService is the Mach service of the extension a team signed.
func endpointSecurityService(team string) (string, error) {
	if !teamIDPattern.MatchString(team) {
		return "", fmt.Errorf("brokerd: %q is not a team ID", team)
	}
	return team + endpointSecurityServiceSuffix, nil
}

// endpointSecurityRequirement is the code requirement the answering process
// must satisfy: the extension, signed by the same Developer ID team as the
// broker with a Developer ID Application certificate.
func endpointSecurityRequirement(team string) (string, error) {
	if !teamIDPattern.MatchString(team) {
		return "", fmt.Errorf("brokerd: %q is not a team ID", team)
	}
	return `anchor apple generic` +
		` and certificate 1[field.1.2.840.113635.100.6.2.6] exists` +
		` and certificate leaf[field.1.2.840.113635.100.6.1.13] exists` +
		` and certificate leaf[subject.OU] = "` + team + `"` +
		` and identifier "` + endpointSecurityID + `"`, nil
}

// lineageVerdict is the extension's answer.
type lineageVerdict int

const (
	// lineageUnknown means the extension cannot tell: it did not see one of
	// the processes begin.
	lineageUnknown lineageVerdict = -1
	lineageNo      lineageVerdict = 0
	lineageYes     lineageVerdict = 1
)

// lineageClient asks the extension. Descends reports whether subject, a
// process named by pid and PID version, is below root. It returns
// errLineageAbsent when no extension is running and errLineagePeer when the
// process answering is not the extension.
type lineageClient interface {
	Descends(ctx context.Context, subject, root procRef) (lineageVerdict, error)
}

// lineageSource gives the classifier the extension's answers and falls back
// quietly. A nil source, or one with no client, answers nothing, and the
// classifier reads public ancestry alone.
type lineageSource struct {
	client lineageClient
	log    *slog.Logger
	now    func() time.Time

	mu    sync.Mutex
	until time.Time // no question is asked before this time
}

func newLineageSource(client lineageClient) *lineageSource {
	if client == nil {
		return nil
	}
	return &lineageSource{client: client, log: slog.Default(), now: time.Now}
}

// descends reports whether the extension proves subject to be below root. Any
// other outcome, whether an unknown or a refusal or a failure, is false: the
// extension can only add to what public ancestry proves, never remove it.
func (l *lineageSource) descends(subject, root procRef) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	if l.now().Before(l.until) {
		l.mu.Unlock()
		return false
	}
	l.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), lineageTimeout)
	defer cancel()
	verdict, err := l.client.Descends(ctx, subject, root)
	switch {
	case err == nil:
		return verdict == lineageYes
	case errors.Is(err, errLineageAbsent):
		l.pause(lineageAbsentRetry)
	case errors.Is(err, errLineagePeer):
		l.pause(lineageFaultRetry)
		l.log.Warn("brokerd: the Endpoint Security extension was not trusted and process ancestry is read from the process table instead", "error", err)
	default:
		l.pause(lineageFaultRetry)
		l.log.Warn("brokerd: the Endpoint Security extension did not answer and process ancestry is read from the process table instead", "error", err)
	}
	return false
}

func (l *lineageSource) pause(d time.Duration) {
	l.mu.Lock()
	l.until = l.now().Add(d)
	l.mu.Unlock()
}
