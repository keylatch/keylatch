package gateway

import (
	"context"

	"github.com/keylatch/keylatch/internal/audit"
)

// AuditSink is where the gateway records events and asks whether it can.
// *audit.Logger is one; a daemon serving several users hands each gateway a
// sink that stamps its user.
type AuditSink interface {
	Log(ctx context.Context, e audit.Event) error
	Ready() error
}

// sinkEmitter lets the gateway's emitter-based paths write to an AuditSink.
type sinkEmitter struct{ AuditSink }

func (s sinkEmitter) Emit(ctx context.Context, e audit.Event) error { return s.Log(ctx, e) }

// emitterOf is the emitter of sink, nil when there is no sink.
func emitterOf(sink AuditSink) audit.Emitter {
	if sink == nil {
		return nil
	}
	return sinkEmitter{sink}
}
