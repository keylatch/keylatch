package brokerd

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// fakeLineage is an extension the test scripts.
type fakeLineage struct {
	verdict lineageVerdict
	err     error
	asked   []procRef // the subject of each question
	roots   []procRef
}

func (f *fakeLineage) Descends(_ context.Context, subject, root procRef) (lineageVerdict, error) {
	f.asked = append(f.asked, subject)
	f.roots = append(f.roots, root)
	return f.verdict, f.err
}

type lineageFixture struct {
	*macFixture
	ext   *fakeLineage
	log   *bytes.Buffer
	clock time.Time
}

func newLineageFixture(t *testing.T, ext *fakeLineage) *lineageFixture {
	t.Helper()
	l := &lineageFixture{macFixture: newMacFixture(t), ext: ext, log: &bytes.Buffer{}, clock: time.Unix(1_700_000_000, 0)}
	l.m.lineage = &lineageSource{
		client: ext,
		log:    slog.New(slog.NewTextHandler(l.log, nil)),
		now:    func() time.Time { return l.clock },
	}
	return l
}

func TestAbsentExtensionLeavesThePublicAncestryWalk(t *testing.T) {
	l := newLineageFixture(t, &fakeLineage{err: errLineageAbsent})
	if got := l.classify(310); got != l.scope {
		t.Errorf("the harness's child = %q, want the session %q", got, l.scope)
	}
	if got := l.classify(110); got != "" {
		t.Errorf("the user's shell = %q, want the user's own", got)
	}
	if got := l.classify(200); got != "" {
		t.Errorf("the launcher = %q, want the user's own", got)
	}
	if n := len(l.ext.asked); n != 1 {
		t.Errorf("an absent extension was asked %d times, want once until it is retried", n)
	}
	if l.log.Len() != 0 {
		t.Errorf("an absent extension wrote %q; it is the normal state of a build without it", l.log.String())
	}
	// Left alone for a while, then asked again.
	l.clock = l.clock.Add(lineageAbsentRetry + time.Second)
	l.table.add(120, 110, 1)
	l.classify(120)
	if n := len(l.ext.asked); n != 2 {
		t.Errorf("after the retry delay it was asked %d times in all, want 2", n)
	}
}

func TestAnsweringExtensionClassifiesWhatTheWalkCannotFollow(t *testing.T) {
	ext := &fakeLineage{verdict: lineageYes}
	l := newLineageFixture(t, ext)
	// A process of the shell's own subtree that the walk calls the user's, and
	// the extension, which saw every fork, says came from the launcher.
	child := l.table.add(130, 110, 1)
	if got := l.classify(130); got != l.scope {
		t.Fatalf("pid 130 = %q, want the session %q", got, l.scope)
	}
	if len(ext.asked) != 1 || ext.asked[0] != child {
		t.Fatalf("asked %v, want a question about %v", ext.asked, child)
	}
	if want := l.session.launcher; ext.roots[0] != want {
		t.Fatalf("the question named root %v, want the launcher %v", ext.roots[0], want)
	}
	// The answer is remembered: the process stays an agent when the extension
	// goes away.
	ext.verdict, ext.err = lineageUnknown, errLineageAbsent
	if got := l.classify(130); got != l.scope {
		t.Errorf("pid 130 = %q after the extension went away, want it to stay in the session", got)
	}
	if l.log.Len() != 0 {
		t.Errorf("unexpected log: %q", l.log.String())
	}
}

func TestExtensionAnswerOfNoOrUnknownLeavesTheWalkInCharge(t *testing.T) {
	for _, v := range []lineageVerdict{lineageNo, lineageUnknown} {
		l := newLineageFixture(t, &fakeLineage{verdict: v})
		l.table.add(130, 110, 1)
		if got := l.classify(130); got != "" {
			t.Errorf("verdict %d: the shell's child = %q, want the user's own", v, got)
		}
		if got := l.classify(310); got != l.scope {
			t.Errorf("verdict %d: the harness's child = %q, want the session", v, got)
		}
	}
}

func TestPeerFailingTheRequirementFallsBackAndIsLogged(t *testing.T) {
	ext := &fakeLineage{verdict: lineageYes, err: errLineagePeer}
	l := newLineageFixture(t, ext)
	l.table.add(130, 110, 1)
	// Whatever the stranger would have said is not used.
	if got := l.classify(130); got != "" {
		t.Errorf("the shell's child = %q, want the walk's answer, the user's own", got)
	}
	if got := l.classify(310); got != l.scope {
		t.Errorf("the harness's child = %q, want the walk's answer, the session", got)
	}
	out := l.log.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "not trusted") || !strings.Contains(out, "code requirement") {
		t.Errorf("log = %q, want a warning that the extension was not trusted", out)
	}
	if n := len(ext.asked); n != 1 {
		t.Errorf("a distrusted extension was asked %d times, want once until it is retried", n)
	}
	if n := strings.Count(out, "level=WARN"); n != 1 {
		t.Errorf("%d warnings for one fault, want 1", n)
	}
	l.clock = l.clock.Add(lineageFaultRetry + time.Second)
	l.classify(130)
	if n := strings.Count(l.log.String(), "level=WARN"); n != 2 {
		t.Errorf("%d warnings after the retry, want 2", n)
	}
}

func TestExtensionThatDoesNotAnswerFallsBackAndIsLogged(t *testing.T) {
	l := newLineageFixture(t, &fakeLineage{err: errors.New("timed out")})
	if got := l.classify(310); got != l.scope {
		t.Errorf("the harness's child = %q, want the session", got)
	}
	if !strings.Contains(l.log.String(), "did not answer") {
		t.Errorf("log = %q, want a warning that the extension did not answer", l.log.String())
	}
}

func TestNoLineageSourceIsNotAnError(t *testing.T) {
	if newLineageSource(nil) != nil {
		t.Fatal("a source was made without a client")
	}
	var l *lineageSource
	if l.descends(procRef{pid: 2}, procRef{pid: 1}) {
		t.Fatal("a nil source proved a descendant")
	}
	f := newMacFixture(t)
	if f.m.lineage != nil {
		t.Fatal("the fixture should classify with the walk alone")
	}
	if got := f.classify(310); got != f.scope {
		t.Errorf("the harness's child = %q, want the session", got)
	}
}

func TestEndpointSecurityNamesFollowTheTeam(t *testing.T) {
	svc, err := endpointSecurityService("ABCDE12345")
	if err != nil || svc != "ABCDE12345.dev.keylatch.endpointsecurity" {
		t.Fatalf("service = %q, %v", svc, err)
	}
	req, err := endpointSecurityRequirement("ABCDE12345")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`anchor apple generic`,
		`certificate leaf[subject.OU] = "ABCDE12345"`,
		`identifier "com.keylatch.app.endpointsecurity"`,
	} {
		if !strings.Contains(req, want) {
			t.Errorf("requirement %q lacks %q", req, want)
		}
	}
	for _, bad := range []string{"", "abcde12345", "ABCDE1234", `ABCDE12345" or anchor apple`, "ABCDE12345\n"} {
		if _, err := endpointSecurityService(bad); err == nil {
			t.Errorf("service accepted team %q", bad)
		}
		if _, err := endpointSecurityRequirement(bad); err == nil {
			t.Errorf("requirement accepted team %q", bad)
		}
	}
}
