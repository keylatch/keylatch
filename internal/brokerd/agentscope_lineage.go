package brokerd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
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

	// lineageBudget bounds all the questions one classification asks.
	lineageBudget = 2 * time.Second
	// lineageSlow is an answer so slow that the extension is left alone for a
	// while after it: a classification must not wait on it again and again.
	lineageSlow = 500 * time.Millisecond
	// lineageSlowPause is how long that lasts.
	lineageSlowPause = 10 * time.Second
	// lineageConcurrent bounds the questions asked at once about different
	// peers; past it the walk decides without them.
	lineageConcurrent = 4
	// lineageNegativeFor is how long "not below any launcher" is remembered for
	// a process, so a busy peer does not ask on every request.
	lineageNegativeFor = time.Second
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
	// errLineageRefused means the extension's Mach service was found and the
	// connection was then refused: the extension is not running, or the
	// process behind the service does not satisfy its code requirement. The
	// two cannot be told apart from the client.
	errLineageRefused = errors.New("brokerd: the connection to the Endpoint Security extension was refused; it is not running or does not satisfy its code requirement")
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
// errLineageAbsent when no extension is running and errLineageRefused when
// its connection is refused.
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

	mu       sync.Mutex
	until    time.Time                // no question is asked before this time
	negative map[procRef]time.Time    // peers found below no launcher, until when
	flights  map[procRef]*lineageCall // questions in flight, by peer

	slotsOnce sync.Once
	slots     chan struct{} // one token per question being asked about a peer
}

// lineageCall is one classification's questions about a peer, shared by every
// concurrent classification of the same peer.
type lineageCall struct {
	done chan struct{}
	root procRef
	ok   bool
}

func newLineageSource(client lineageClient) *lineageSource {
	if client == nil {
		return nil
	}
	return &lineageSource{client: client, log: slog.Default(), now: time.Now}
}

// nearest returns the launcher among roots that subject descends from, the
// deepest one when it descends from several nested ones. Any other outcome,
// whether an unknown or a refusal or a failure, is false: the extension can
// only add to what public ancestry proves, never remove it. The questions of
// one call share a single time budget.
func (l *lineageSource) nearest(subject procRef, roots []procRef) (procRef, bool) {
	if l == nil || len(roots) == 0 {
		return procRef{}, false
	}
	l.mu.Lock()
	now := l.now()
	if now.Before(l.until) {
		l.mu.Unlock()
		return procRef{}, false
	}
	if t, ok := l.negative[subject]; ok {
		if now.Before(t) {
			l.mu.Unlock()
			return procRef{}, false
		}
		delete(l.negative, subject)
	}
	if c, ok := l.flights[subject]; ok {
		l.mu.Unlock()
		<-c.done
		return c.root, c.ok && slices.Contains(roots, c.root)
	}
	l.slotsOnce.Do(func() { l.slots = make(chan struct{}, lineageConcurrent) })
	select {
	case l.slots <- struct{}{}:
	default:
		// Too many peers are being asked about already; the walk decides.
		l.mu.Unlock()
		return procRef{}, false
	}
	c := &lineageCall{done: make(chan struct{})}
	if l.flights == nil {
		l.flights = map[procRef]*lineageCall{}
	}
	l.flights[subject] = c
	l.mu.Unlock()

	c.root, c.ok = l.ask(subject, roots)
	<-l.slots

	l.mu.Lock()
	delete(l.flights, subject)
	if !c.ok && l.now().After(l.until) {
		if l.negative == nil {
			l.negative = map[procRef]time.Time{}
		}
		if len(l.negative) > 1024 {
			clear(l.negative)
		}
		l.negative[subject] = l.now().Add(lineageNegativeFor)
	}
	l.mu.Unlock()
	close(c.done)
	return c.root, c.ok
}

func (l *lineageSource) ask(subject procRef, roots []procRef) (procRef, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), lineageBudget)
	defer cancel()
	var hits []procRef
	for _, root := range roots {
		v, ok := l.query(ctx, subject, root)
		if !ok {
			return procRef{}, false
		}
		if v == lineageYes {
			hits = append(hits, root)
		}
	}
	switch len(hits) {
	case 0:
		return procRef{}, false
	case 1:
		return hits[0], true
	}
	// Nested sessions: the nearest launcher is the one below all the others.
	for _, c := range hits {
		deepest := true
		for _, d := range hits {
			if c == d {
				continue
			}
			if v, ok := l.query(ctx, c, d); !ok || v != lineageYes {
				deepest = false
				break
			}
		}
		if deepest {
			return c, true
		}
	}
	return hits[0], true
}

// query asks once and handles a failure by leaving the extension alone for a
// while. ok is false when no answer could be had.
func (l *lineageSource) query(ctx context.Context, subject, root procRef) (lineageVerdict, bool) {
	start := l.now()
	verdict, err := l.client.Descends(ctx, subject, root)
	switch {
	case err == nil:
		if l.now().Sub(start) > lineageSlow {
			l.pause(lineageSlowPause)
		}
		return verdict, true
	case errors.Is(err, errLineageAbsent):
		l.pause(lineageAbsentRetry)
	case errors.Is(err, context.DeadlineExceeded):
		// Too slow, not broken: the same short pause as a slow answer, and no
		// warning.
		l.pause(lineageSlowPause)
	case errors.Is(err, errLineageRefused):
		l.pause(lineageFaultRetry)
		l.log.Warn("brokerd: the connection to the Endpoint Security extension was refused, so it is not running or not trusted; process ancestry is read from the process table instead", "error", err)
	default:
		l.pause(lineageFaultRetry)
		l.log.Warn("brokerd: the Endpoint Security extension did not answer and process ancestry is read from the process table instead", "error", err)
	}
	return lineageUnknown, false
}

func (l *lineageSource) pause(d time.Duration) {
	l.mu.Lock()
	l.until = l.now().Add(d)
	l.mu.Unlock()
}
