package brokerd

import (
	"context"
	"fmt"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/control"
	"github.com/keylatch/keylatch/internal/presence"
)

// peerPresence verifies presence for a peer of the partition that uid names.
func (s *Server) peerPresence(uid uint32) func(context.Context, control.Peer, presence.Action, string) error {
	return func(ctx context.Context, peer control.Peer, action presence.Action, summary string) error {
		if peer.UID != uid || peer.PID <= 0 || peer.Start == "" {
			return fmt.Errorf("%w: peer does not belong to this partition", ErrPresenceUnavailable)
		}
		if s.presence == nil || s.presence.Method == nil {
			return ErrPresenceUnavailable
		}
		subject := Subject{UID: uid, PID: peer.PID, PIDVersion: peer.PIDVersion, Start: peer.Start, Exe: peer.Exe, Cgroup: peer.Cgroup}
		if err := audit.Ready(s.cfg.Audit); err != nil {
			return fmt.Errorf("%w: the audit log cannot record the decision: %v", ErrPresenceUnavailable, err)
		}
		if s.presence.locked(subject.lockKey()) {
			return ErrPresenceLocked
		}
		if !s.presence.claim(uid) {
			return ErrPromptOpen
		}
		defer s.presence.release(uid)
		err := s.presence.Method.Verify(ctx, subject, string(action), withPeer(summary, subject))
		if s.presence.outcome(subject.lockKey(), err) {
			logAuditLoss("presence.decision", s.cfg.Audit.Emit(ctx, audit.Event{Action: audit.ActionPresenceDecision, Outcome: audit.OutcomeDenied, Extra: map[string]any{
				"operation": string(action), "result": "locked", "reason": "locked out for " + LockoutFor.String() + " after declined prompts",
			}}))
		}
		return err
	}
}
