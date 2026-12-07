package brokerd

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeLineage is an extension the test scripts. fn, when set, answers per
// question; otherwise every question gets verdict and err.
type fakeLineage struct {
	verdict lineageVerdict
	err     error
	fn      func(subject, root procRef) (lineageVerdict, error)
	asked   []procRef // the subject of each question
	roots   []procRef
	onAsk   func()
}

func (f *fakeLineage) Descends(_ context.Context, subject, root procRef) (lineageVerdict, error) {
	f.asked = append(f.asked, subject)
	f.roots = append(f.roots, root)
	if f.onAsk != nil {
		f.onAsk()
	}
	if f.fn != nil {
		return f.fn(subject, root)
	}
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

// orphan adds a process the kernel moved to launchd, which the walk cannot
// follow.
func (l *lineageFixture) orphan(pid int) procRef { return l.table.add(pid, 1, 1) }

// nested adds a second session whose launcher (320) runs under the first
// session's harness (300), with its own harness (330). Its id sorts after the
// first's.
func (l *lineageFixture) nested() (*macSession, string) {
	launcher := l.table.add(320, 300, 1)
	l.table.add(330, 320, 1)
	hosts, err := l.m.ancestors(launcher)
	if err != nil {
		l.t.Fatal(err)
	}
	scope := macScope(macUser, "s2")
	sc := &macSession{uid: macUser, cgroup: scope, launcher: launcher, hosts: hosts, known: map[procRef]struct{}{}}
	l.live["s2"] = true
	l.m.sessions["s2"] = sc
	return sc, scope
}

func TestAbsentExtensionLeavesThePublicAncestryWalk(t *testing.T) {
	l := newLineageFixture(t, &fakeLineage{err: errLineageAbsent})
	l.orphan(130)
	l.orphan(131)
	if got := l.classify(310); got != l.scope {
		t.Errorf("the harness's child = %q, want the session %q", got, l.scope)
	}
	if got := l.classify(110); got != "" {
		t.Errorf("the user's shell = %q, want the user's own", got)
	}
	if n := len(l.ext.asked); n != 0 {
		t.Errorf("peers the walk proved caused %d questions, want none", n)
	}
	if got := l.classify(130); got != l.scope {
		t.Errorf("the orphan = %q, want the walk's answer, the session", got)
	}
	l.classify(131)
	if n := len(l.ext.asked); n != 1 {
		t.Errorf("an absent extension was asked %d times, want once until it is retried", n)
	}
	if l.log.Len() != 0 {
		t.Errorf("an absent extension wrote %q; it is the normal state of a build without it", l.log.String())
	}
	l.clock = l.clock.Add(lineageAbsentRetry + time.Second)
	l.orphan(132)
	l.classify(132)
	if n := len(l.ext.asked); n != 2 {
		t.Errorf("after the retry delay it was asked %d times in all, want 2", n)
	}
}

func TestAnsweringExtensionClassifiesWhatTheWalkCannotFollow(t *testing.T) {
	ext := &fakeLineage{verdict: lineageYes}
	l := newLineageFixture(t, ext)
	child := l.orphan(130)
	if got := l.classify(130); got != l.scope {
		t.Fatalf("pid 130 = %q, want the session %q", got, l.scope)
	}
	if len(ext.asked) != 1 || ext.asked[0] != child || ext.roots[0] != l.session.launcher {
		t.Fatalf("asked %v about %v, want one question about %v and the launcher", ext.asked, ext.roots, child)
	}
	// The answer is remembered: the process stays in the session when the
	// extension goes away.
	ext.verdict, ext.err = lineageUnknown, errLineageAbsent
	if got := l.classify(130); got != l.scope {
		t.Errorf("pid 130 = %q after the extension went away, want it to stay in the session", got)
	}
	if l.log.Len() != 0 {
		t.Errorf("unexpected log: %q", l.log.String())
	}
}

func TestExtensionAttributesAnOrphanToTheSessionItCameFrom(t *testing.T) {
	// Two sessions, the first sorting first. The orphan came from the second's
	// harness, and only the second's launcher answers yes.
	l := newLineageFixture(t, nil)
	second, scope2 := l.nested()
	l.ext = &fakeLineage{fn: func(_, root procRef) (lineageVerdict, error) {
		if root == second.launcher {
			return lineageYes, nil
		}
		return lineageNo, nil
	}}
	l.m.lineage.client = l.ext
	l.orphan(350)
	if got := l.classify(350); got != scope2 {
		t.Errorf("the orphan = %q, want the second session %q, not the first", got, l.scope)
	}
	// The walk alone proves the nearest launcher of an ordinary descendant.
	l.table.add(340, 330, 1)
	if got := l.classify(340); got != scope2 {
		t.Errorf("a child of the second harness = %q, want %q", got, scope2)
	}
}

func TestExtensionPicksTheNearestOfNestedLaunchers(t *testing.T) {
	l := newLineageFixture(t, nil)
	second, scope2 := l.nested()
	first := l.session.launcher
	l.ext = &fakeLineage{fn: func(subject, root procRef) (lineageVerdict, error) {
		// The orphan is below both launchers, and the second is below the first.
		switch {
		case subject == second.launcher && root == first:
			return lineageYes, nil
		case subject == second.launcher || subject == first:
			return lineageNo, nil
		}
		return lineageYes, nil
	}}
	l.m.lineage.client = l.ext
	l.orphan(350)
	if got := l.classify(350); got != scope2 {
		t.Errorf("the orphan below both = %q, want the nearest, %q", got, scope2)
	}
}

func TestExtensionIsNotAskedAboutThePeersTheWalkSettles(t *testing.T) {
	ext := &fakeLineage{verdict: lineageYes}
	l := newLineageFixture(t, ext)
	l.table.add(120, 110, 1)
	for _, pid := range []int{110, 120, 200, 300, 310} {
		l.classify(pid)
	}
	if n := len(ext.asked); n != 0 {
		t.Errorf("the extension was asked %d times about peers the walk settles, want none", n)
	}
	if got := l.classify(120); got != "" {
		t.Errorf("the user's own = %q, want the user's own", got)
	}
}

func TestExtensionAnswerOfNoOrUnknownLeavesTheWalkInCharge(t *testing.T) {
	for _, v := range []lineageVerdict{lineageNo, lineageUnknown} {
		l := newLineageFixture(t, &fakeLineage{verdict: v})
		l.orphan(130)
		if got := l.classify(130); got != l.scope {
			t.Errorf("verdict %d: the orphan = %q, want the walk's answer, the session", v, got)
		}
	}
}

func TestRefusedConnectionFallsBackAndIsLogged(t *testing.T) {
	ext := &fakeLineage{verdict: lineageYes, err: errLineageRefused}
	l := newLineageFixture(t, ext)
	l.orphan(130)
	l.orphan(131)
	if got := l.classify(130); got != l.scope {
		t.Errorf("the orphan = %q, want the walk's answer, the session", got)
	}
	l.classify(131)
	out := l.log.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "refused") || !strings.Contains(out, "not trusted") {
		t.Errorf("log = %q, want a warning that the connection was refused", out)
	}
	if n := len(ext.asked); n != 1 {
		t.Errorf("a distrusted extension was asked %d times, want once until it is retried", n)
	}
	l.clock = l.clock.Add(lineageFaultRetry + time.Second)
	l.orphan(132)
	l.classify(132)
	if n := strings.Count(l.log.String(), "level=WARN"); n != 2 {
		t.Errorf("%d warnings after the retry, want 2", n)
	}
}

func TestExtensionThatDoesNotAnswerFallsBackAndIsLogged(t *testing.T) {
	l := newLineageFixture(t, &fakeLineage{err: errors.New("timed out")})
	l.orphan(130)
	if got := l.classify(130); got != l.scope {
		t.Errorf("the orphan = %q, want the session", got)
	}
	if !strings.Contains(l.log.String(), "did not answer") {
		t.Errorf("log = %q, want a warning that the extension did not answer", l.log.String())
	}
}

func TestDeadlineIsASlowAnswerNotAFault(t *testing.T) {
	ext := &fakeLineage{err: context.DeadlineExceeded}
	l := newLineageFixture(t, ext)
	l.orphan(130)
	l.orphan(131)
	l.classify(130)
	l.classify(131)
	if l.log.Len() != 0 {
		t.Errorf("a timeout wrote %q, want no warning", l.log.String())
	}
	if len(ext.asked) != 1 {
		t.Errorf("asked %d times, want the extension left alone after the timeout", len(ext.asked))
	}
	l.clock = l.clock.Add(lineageSlowPause + time.Second)
	l.orphan(132)
	l.classify(132)
	if len(ext.asked) != 2 {
		t.Errorf("asked %d times after the short pause, want 2", len(ext.asked))
	}
}

func TestQuestionsAboutDifferentPeersAreCapped(t *testing.T) {
	block := make(chan struct{})
	started := make(chan struct{}, 16)
	ext := &fakeLineageFunc{f: func() { started <- struct{}{}; <-block }}
	l := newLineageFixture(t, nil)
	l.m.lineage.client = ext
	var wg sync.WaitGroup
	for pid := 130; pid < 130+lineageConcurrent; pid++ {
		l.orphan(pid)
	}
	l.orphan(250)
	for pid := 130; pid < 130+lineageConcurrent; pid++ {
		wg.Add(1)
		go func(pid int) { defer wg.Done(); l.classify(pid) }(pid)
	}
	for range lineageConcurrent {
		<-started
	}
	// One more peer while all slots are busy: the walk decides, no question.
	if got := l.classify(250); got != l.scope {
		t.Errorf("over the cap = %q, want the walk's answer", got)
	}
	if n := ext.count(); n != lineageConcurrent {
		t.Errorf("%d questions started, want %d", n, lineageConcurrent)
	}
	close(block)
	wg.Wait()
}

// fakeLineageFunc counts questions and runs f in each.
type fakeLineageFunc struct {
	mu sync.Mutex
	n  int
	f  func()
}

func (f *fakeLineageFunc) Descends(context.Context, procRef, procRef) (lineageVerdict, error) {
	f.mu.Lock()
	f.n++
	f.mu.Unlock()
	f.f()
	return lineageNo, nil
}

func (f *fakeLineageFunc) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func TestNegativeAnswerIsRememberedBrieflyPerPeer(t *testing.T) {
	ext := &fakeLineage{verdict: lineageNo}
	l := newLineageFixture(t, ext)
	l.orphan(130)
	l.classify(130)
	l.classify(130)
	if n := len(ext.asked); n != 1 {
		t.Fatalf("asked %d times within a second, want once", n)
	}
	l.clock = l.clock.Add(lineageNegativeFor + time.Millisecond)
	l.classify(130)
	if n := len(ext.asked); n != 2 {
		t.Errorf("asked %d times after the delay, want 2", n)
	}
}

func TestSlowExtensionIsLeftAloneForAWhile(t *testing.T) {
	ext := &fakeLineage{verdict: lineageNo}
	l := newLineageFixture(t, ext)
	ext.onAsk = func() { l.clock = l.clock.Add(lineageSlow + time.Millisecond) }
	l.orphan(130)
	l.orphan(131)
	l.classify(130)
	l.classify(131)
	if n := len(ext.asked); n != 1 {
		t.Errorf("asked %d times, want the slow extension left alone after one", n)
	}
	l.clock = l.clock.Add(lineageSlowPause + time.Second)
	l.orphan(132)
	l.classify(132)
	if n := len(ext.asked); n != 2 {
		t.Errorf("asked %d times after the pause, want 2", n)
	}
}

func TestNoLineageSourceIsNotAnError(t *testing.T) {
	if newLineageSource(nil) != nil {
		t.Fatal("a source was made without a client")
	}
	var l *lineageSource
	if _, ok := l.nearest(procRef{pid: 2}, []procRef{{pid: 1}}); ok {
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
