//go:build experimental && securitysuite

// Requires the securitysuite build tag; excluded from the ordinary
// go test ./... run. Run with: go test -tags securitysuite ./...
package sharedsecret_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keylatch/keylatch/internal/team"
	"github.com/keylatch/keylatch/internal/team/sharedsecret"
	"github.com/keylatch/keylatch/internal/trust"
)

type rejectVerifier struct{}

func (rejectVerifier) VerifyPresenceProof(context.Context, trust.PresenceProof) error {
	return errors.New("proof not issued by the root")
}

// Read must reject a stale proof and a proof the root does not verify, even
// when ConfirmedAt is nonzero.
func TestSecurityRegression_SharedSecretPresence(t *testing.T) {
	priv, pub, e := sharedsecret.GenerateAGEKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	member := team.Member{ID: "audit", HMAC: "audit-hmac", Role: team.RoleDeveloper, Status: team.MemberActive, AgePublicKey: pub}
	s, e := sharedsecret.Create(context.Background(), "audit-team", "audit-secret", []byte("synthetic-secret"), []team.Member{member})
	if e != nil {
		t.Fatal(e)
	}
	member.AgePublicKey = priv

	stale := trust.PresenceProof{ConfirmedAt: time.Now().Add(-365 * 24 * time.Hour)}
	if value, e := sharedsecret.Read(context.Background(), s, member, stale, okVerifier{}); !errors.Is(e, sharedsecret.ErrHardwarePresenceRequired) || value != nil {
		t.Fatalf("year-old proof: value=%q err=%v, want ErrHardwarePresenceRequired", value, e)
	}

	forged := trust.PresenceProof{ConfirmedAt: time.Now()}
	if value, e := sharedsecret.Read(context.Background(), s, member, forged, rejectVerifier{}); !errors.Is(e, sharedsecret.ErrHardwarePresenceRequired) || value != nil {
		t.Fatalf("unverified proof: value=%q err=%v, want ErrHardwarePresenceRequired", value, e)
	}

	if _, e := sharedsecret.Read(context.Background(), s, member, forged, nil); !errors.Is(e, sharedsecret.ErrHardwarePresenceRequired) {
		t.Fatalf("no verifier: err=%v, want ErrHardwarePresenceRequired", e)
	}
}
