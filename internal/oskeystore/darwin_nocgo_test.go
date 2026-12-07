//go:build darwin && !cgo

package oskeystore_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/oskeystore"
)

func TestNoCgoBuildReportsTheReason(t *testing.T) {
	oskeystore.AllowOSKeystore(t)
	_, err := oskeystore.Default()
	var u *oskeystore.UnavailableError
	if !errors.As(err, &u) || !errors.Is(err, oskeystore.ErrUnavailable) {
		t.Fatalf("err = %#v", err)
	}
	if !strings.Contains(u.Reason, "built with cgo") {
		t.Fatalf("reason = %q", u.Reason)
	}
	if k := oskeystore.CodeSigning().Kind; k != oskeystore.SigningUnknown {
		t.Fatalf("signing kind = %q", k)
	}
}
