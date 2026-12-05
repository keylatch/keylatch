package brokerd

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
)

// ProofTTL is how long a presence proof stays valid. A proof is single use.
const ProofTTL = 60 * time.Second

// polkitAction is declared in packaging/linux/polkit/dev.keylatch.policy with
// auth_self: the user's own password every time, nothing retained
// (auth_self_keep is never used).
const polkitAction = "dev.keylatch.privileged"

// Presence errors. A proof that is unknown, spent or never issued is reported
// the same way, so a caller learns nothing about proofs it does not hold.
var (
	ErrPresenceRequired    = errors.New("brokerd: this request needs a presence proof")
	ErrProofInvalid        = errors.New("brokerd: the presence proof is not valid for this request")
	ErrProofExpired        = errors.New("brokerd: the presence proof has expired")
	ErrPresenceUnavailable = errors.New("brokerd: the daemon has no way to verify presence on this host")
	ErrAgentPresence       = errors.New("brokerd: an agent session cannot ask for presence")
	ErrPresenceLocked      = errors.New("brokerd: too many declined presence prompts for this user; no prompt is shown until the lockout ends")
)

// A user who declines or leaves unanswered LockoutAfter prompts in a row gets
// no further prompt for LockoutFor: a process that keeps asking cannot bury the
// human in dialogs until one is clicked through.
const (
	LockoutAfter = 3
	LockoutFor   = 5 * time.Minute
)

// Subject is the process presence is asked for: the peer, never the daemon.
type Subject struct {
	PID int
	// PIDVersion is the requester's PID version where the platform has one
	// (macOS), zero otherwise.
	PIDVersion uint32
	Start      string
	UID        uint32
	// Exe is the executable path the platform identification read for the peer,
	// when it did; Linux reads it from the kernel when asking.
	Exe string
	// Cgroup is the control group of the peer; with the user it identifies the
	// requester that declined prompts are counted against.
	Cgroup string
	// Answer is what the requester sent with presence.begin: its answer to the
	// platform prompt. A method that needs one reads it and clears it; it is
	// never logged or audited.
	Answer []byte
	// Digest is the digest of the request being approved, which an answer may
	// be bound to.
	Digest string
	// Session is the Windows session of the peer, read from the verified pipe
	// client and never from request content. 0 where there is none.
	Session uint32
}

// lockKey names whose declined prompts count together: the user and the control
// group of the process that asked, so a process that keeps asking in its own
// group locks out itself and not the human in another one. Where no group is
// known the whole user shares one count.
func (s Subject) lockKey() string { return fmt.Sprintf("%d|%s", s.UID, s.Cgroup) }

// PresenceMethod verifies that the human at the machine approved an action.
type PresenceMethod interface {
	Name() string
	Verify(ctx context.Context, subject Subject, action, summary string) error
}

// Polkit asks polkit, which shows the user's own authentication dialog, to
// authorize dev.keylatch.privileged for the peer process as a unix-process
// subject (pid, start time, uid). The daemon runs pkcheck, which makes the same
// CheckAuthorization call with AllowUserInteraction over the system bus.
type Polkit struct {
	// Bin is the pkcheck executable. Its location is fixed: PATH belongs to the
	// caller, and a planted pkcheck would approve everything.
	Bin string
	// Run executes Bin with args; nil runs it for real.
	Run func(ctx context.Context, bin string, args ...string) error
}

// NewPolkit returns the polkit method when pkcheck is installed, and nil
// otherwise.
func NewPolkit() *Polkit {
	for _, p := range []string{"/usr/bin/pkcheck", "/bin/pkcheck"} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return &Polkit{Bin: p}
		}
	}
	return nil
}

// Name implements PresenceMethod.
func (*Polkit) Name() string { return "polkit" }

// Verify implements PresenceMethod.
func (p *Polkit) Verify(ctx context.Context, s Subject, action, summary string) error {
	if s.PID <= 0 || s.Start == "" {
		return fmt.Errorf("%w: the peer cannot be named to polkit", ErrPresenceUnavailable)
	}
	args := []string{
		"--action-id", polkitAction,
		"--process", fmt.Sprintf("%d,%s,%d", s.PID, s.Start, s.UID),
		"--allow-user-interaction",
		"--detail", "keylatch.action", action,
		"--detail", "keylatch.summary", summary,
		"--detail", "polkit.message", action + "\n" + summary,
	}
	run := p.Run
	if run == nil {
		run = func(ctx context.Context, bin string, args ...string) error {
			return exec.CommandContext(ctx, bin, args...).Run() //nolint:gosec // G204: fixed binary, the arguments are numbers and daemon-built text
		}
	}
	if err := run(ctx, p.Bin, args...); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("polkit refused (exit %d)", exit.ExitCode())
		}
		return fmt.Errorf("%w: %v", ErrPresenceUnavailable, err)
	}
	return nil
}

type proofRecord struct {
	uid     uint32
	digest  string
	method  string
	expires time.Time
}

// Proofs issues and spends presence proofs.
type Proofs struct {
	now func() time.Time

	mu sync.Mutex
	m  map[string]proofRecord
}

// NewProofs returns an empty proof table.
func NewProofs(now func() time.Time) *Proofs {
	if now == nil {
		now = time.Now
	}
	return &Proofs{now: now, m: map[string]proofRecord{}}
}

// Issue records a proof for uid and the request digest.
func (p *Proofs) Issue(uid uint32, digest, method string) brokerapi.Proof {
	var raw [brokerapi.ProofLen]byte
	_, _ = rand.Read(raw[:])
	id := hex.EncodeToString(raw[:])
	exp := p.now().Add(ProofTTL)
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, r := range p.m {
		if p.now().After(r.expires) {
			delete(p.m, k)
		}
	}
	p.m[id] = proofRecord{uid: uid, digest: digest, method: method, expires: exp}
	return brokerapi.Proof{ID: id, Digest: digest, Method: method, ExpiresAt: exp.Unix()}
}

// Consume spends the proof id for uid and the request digest. A proof is
// removed the first time it is presented, whether or not it matches, so a
// guessed or replayed proof is worth nothing.
func (p *Proofs) Consume(id string, uid uint32, digest string) error {
	if id == "" {
		return ErrPresenceRequired
	}
	p.mu.Lock()
	r, ok := p.m[id]
	delete(p.m, id)
	p.mu.Unlock()
	switch {
	case !ok:
		return ErrProofInvalid
	case p.now().After(r.expires):
		return ErrProofExpired
	case r.uid != uid || subtle.ConstantTimeCompare([]byte(r.digest), []byte(digest)) != 1:
		return ErrProofInvalid
	}
	return nil
}

// ErrPresenceTimeout means nobody answered a presence prompt in time. The
// platform methods wrap it; it never counts as a decline.
var ErrPresenceTimeout = errors.New("brokerd: the presence prompt was not answered in time")

// PromptTimeout bounds how long the daemon waits for the human to answer.
const PromptTimeout = 2 * time.Minute

// ErrPromptOpen means a presence prompt for this user is already waiting for an
// answer. One at a time keeps a process from burying the human in dialogs.
var ErrPromptOpen = errors.New("brokerd: a presence prompt is already open for this user")

// Presence is the daemon's own verification of human presence.
type Presence struct {
	Method PresenceMethod
	Proofs *Proofs
	Audit  audit.Emitter
	// Timeout overrides PromptTimeout.
	Timeout time.Duration

	mu    sync.Mutex
	open  map[uint32]bool
	fails map[string]*declines
}

type declines struct {
	n     int
	last  time.Time
	until time.Time
}

// declineDecay is how long a decline counts toward a lockout: declines spread
// further apart than this never add up, so a prompt that goes unanswered now
// and then cannot, over a day, lock the user out.
const declineDecay = LockoutFor

func (p *Presence) now() time.Time {
	if p.Proofs != nil {
		return p.Proofs.now()
	}
	return time.Now()
}

// locked reports that uid is in a lockout.
func (p *Presence) locked(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.fails[key]
	return d != nil && p.now().Before(d.until)
}

// outcome counts a prompt's answer: an approval clears the count, a refusal by
// the person adds to it, and the one that reaches LockoutAfter within
// declineDecay of the one before starts the lockout. A prompt nobody answered
// in time is not a refusal, and neither is a method that is unavailable: on
// Windows and macOS the count is the whole user's, so an unanswered prompt must
// not add up to a lockout.
func (p *Presence) outcome(key string, err error) (lockedNow bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for k, e := range p.fails {
		if k != key && now.After(e.until) && now.Sub(e.last) > declineDecay {
			delete(p.fails, k)
		}
	}
	switch {
	case err == nil:
		delete(p.fails, key)
	case errors.Is(err, ErrPresenceUnavailable), errors.Is(err, ErrPresenceTimeout), errors.Is(err, context.DeadlineExceeded):
	default:
		if p.fails == nil {
			p.fails = map[string]*declines{}
		}
		d := p.fails[key]
		if d == nil {
			d = &declines{}
			p.fails[key] = d
		}
		if now.Sub(d.last) > declineDecay {
			d.n = 0
		}
		d.n++
		d.last = now
		if d.n >= LockoutAfter {
			d.n, d.until = 0, now.Add(LockoutFor)
			return true
		}
	}
	return false
}

// withPeer names the requesting process in what the human reads, so a prompt
// raised by an unexpected program looks unexpected: the executable the kernel
// resolved for the peer (never its self-chosen process name) and the name of
// its parent. Nothing comes from the request.
func withPeer(summary string, s Subject) string {
	exe := s.Exe
	if exe == "" && s.PID > 0 {
		exe, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", s.PID))
	}
	var parent string
	if chain := llmcontext.ChainOf(s.PID); len(chain) > 1 && len(chain[1].Names) > 0 {
		parent = chain[1].Names[0]
	}
	if exe == "" && parent == "" {
		return summary
	}
	who := "an unknown executable"
	if exe != "" {
		who = approval.DisplaySafe(exe)
	}
	if parent != "" {
		who += ", started by " + approval.DisplaySafe(parent)
	}
	return fmt.Sprintf("Requested by %s (pid %d)\n%s", who, s.PID, summary)
}

func (p *Presence) claim(uid uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[uid] {
		return false
	}
	if p.open == nil {
		p.open = map[uint32]bool{}
	}
	p.open[uid] = true
	return true
}

func (p *Presence) release(uid uint32) {
	p.mu.Lock()
	delete(p.open, uid)
	p.mu.Unlock()
}

// MethodName names the method, or "none" when the daemon cannot verify presence.
func (p *Presence) MethodName() string {
	if p == nil || p.Method == nil {
		return "none"
	}
	return p.Method.Name()
}

// Begin asks the human to approve target on behalf of the peer and, on
// approval, issues a proof for exactly that request. The sentence the human
// reads is built here from the request, not taken from the client.
func (p *Presence) Begin(ctx context.Context, s Subject, res callerkind.Result, target brokerapi.Request) (brokerapi.Proof, error) {
	return p.begin(ctx, s, res, target, nil)
}

// begin is Begin with the policy files now in force, so that the prompt for a
// policy change can say what it changes. A nil map describes the request alone.
func (p *Presence) begin(ctx context.Context, s Subject, res callerkind.Result, target brokerapi.Request, current map[string][]byte) (brokerapi.Proof, error) {
	action, summary := target.Describe()
	if current != nil {
		action, summary = target.DescribeAgainst(current)
	}
	digest := target.Digest()
	s.Digest = digest
	defer func() { clear(s.Answer) }()
	// The kind of proof is recorded, never its content.
	answerKind := "none"
	if p != nil && p.Method != nil {
		if k, ok := p.Method.(interface{ AnswerKind(Subject) string }); ok {
			answerKind = k.AnswerKind(s)
		}
	}
	record := func(result, reason string) error {
		if p == nil || p.Audit == nil {
			return nil
		}
		outcome := audit.OutcomeOK
		if result != "approved" {
			outcome = audit.OutcomeDenied
		}
		extra := map[string]any{"operation": action, "method": p.MethodName(), "result": result, "digest": digest, "caller_kind": string(res.Kind), "answer_kind": answerKind}
		if s.Exe != "" {
			extra["requester_exe"] = s.Exe
		}
		if reason != "" {
			extra["reason"] = reason
		}
		return p.Audit.Emit(ctx, audit.Event{Action: audit.ActionPresenceDecision, Outcome: outcome, Extra: extra})
	}
	// A decision that cannot be recorded is not made: no prompt is shown and no
	// proof is issued. A refusal stands whether or not it could be recorded.
	refuse := func(result, reason string) {
		logAuditLoss("presence.decision", record(result, reason))
	}
	if p != nil && p.Audit != nil {
		if err := audit.Ready(p.Audit); err != nil {
			return brokerapi.Proof{}, fmt.Errorf("%w: the audit log cannot record the decision: %v", ErrPresenceUnavailable, err)
		}
	}
	switch {
	case !res.MayAskPresence():
		refuse("refused", "agent session")
		return brokerapi.Proof{}, ErrAgentPresence
	case p == nil || p.Method == nil:
		refuse("unavailable", "no presence method")
		return brokerapi.Proof{}, ErrPresenceUnavailable
	}
	if p.locked(s.lockKey()) {
		refuse("refused", "locked out after declined prompts")
		return brokerapi.Proof{}, ErrPresenceLocked
	}
	if !p.claim(s.UID) {
		refuse("refused", "a prompt is already open")
		return brokerapi.Proof{}, ErrPromptOpen
	}
	defer p.release(s.UID)
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = PromptTimeout
	}
	vctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := p.Method.Verify(vctx, s, action, withPeer(summary, s)); err != nil {
		if p.outcome(s.lockKey(), err) {
			refuse("denied", err.Error()+"; locked out for "+LockoutFor.String())
			return brokerapi.Proof{}, err
		}
		refuse("denied", err.Error())
		return brokerapi.Proof{}, err
	}
	p.outcome(s.lockKey(), nil)
	if err := record("approved", ""); err != nil {
		return brokerapi.Proof{}, fmt.Errorf("%w: the audit log cannot record the decision: %v", ErrPresenceUnavailable, err)
	}
	return p.Proofs.Issue(s.UID, digest, p.Method.Name()), nil
}

// Require checks that req carries a proof issued for it to uid.
func (p *Presence) Require(uid uint32, req brokerapi.Request) error {
	if p == nil || p.Proofs == nil {
		return ErrPresenceUnavailable
	}
	return p.Proofs.Consume(req.Proof, uid, req.Digest())
}

func subjectOf(pid int, start string, uid uint32) Subject {
	return Subject{PID: pid, Start: start, UID: uid}
}

func uidString(uid uint32) string { return strconv.FormatUint(uint64(uid), 10) }
