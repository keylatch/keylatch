package onboarding

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestEveryErrorNamesAnApprovedNextCommand(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Catalogue() {
		if e.Code == "" || e.Message == "" {
			t.Errorf("%+v: code and message are required", e)
		}
		if seen[e.Code] {
			t.Errorf("duplicate code %s", e.Code)
		}
		seen[e.Code] = true
		if e.Next == "" {
			t.Errorf("%s has no next command", e.Code)
			continue
		}
		next := e.Next
		if strings.HasPrefix(next, "docker compose ") {
			// A Docker-path command runs keylatch in the container.
			if !slices.ContainsFunc(DockerCommandPrefixes, func(p string) bool { return strings.HasPrefix(next, p) }) {
				t.Errorf("%s: next %q is not an approved Docker command", e.Code, next)
				continue
			}
			if i := strings.Index(next, "/keylatch "); i >= 0 {
				next = strings.TrimPrefix(next[i:], "/")
			} else {
				continue
			}
		}
		if !strings.HasPrefix(next, "keylatch ") {
			t.Errorf("%s: next %q does not start with keylatch", e.Code, e.Next)
			continue
		}
		if msg := checkCommand(strings.Fields(strings.TrimPrefix(next, "keylatch ")), true); msg != "" {
			t.Errorf("%s: %s", e.Code, msg)
		}
	}
	if len(seen) < 15 {
		t.Errorf("the catalogue has %d errors", len(seen))
	}
}

func TestCatalogueIsSortedAndComplete(t *testing.T) {
	c := Catalogue()
	for i := 1; i < len(c); i++ {
		if c[i-1].Code >= c[i].Code {
			t.Errorf("%s is out of order", c[i].Code)
		}
	}
	for _, want := range []*NextStepError{
		ErrVaultNotFound, ErrVaultLocked, ErrConnectVerifyFailed, ErrBrokerUnavailable,
		ErrBrokerInstallFailed, ErrNoAgents, ErrCheckFailed,
		ErrTryFailed, ErrDockerTokenMissing,
	} {
		found := false
		for _, e := range c {
			found = found || *e == *want
		}
		if !found {
			t.Errorf("%s is not in the catalogue", want.Code)
		}
	}
}

func TestNextStepErrorWrapping(t *testing.T) {
	cause := errors.New("exit status 1")
	err := fmt.Errorf("vault step: %w", ErrVaultLocked.With(cause))

	if !errors.Is(err, ErrVaultLocked) {
		t.Error("errors.Is does not match the catalogue value")
	}
	if errors.Is(err, ErrVaultNotFound) {
		t.Error("errors.Is matched another code")
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is does not reach the cause")
	}
	var n *NextStepError
	if !errors.As(err, &n) || n.Next != "keylatch setup vault" {
		t.Errorf("errors.As gave %+v", n)
	}
	if next, ok := NextOf(err); !ok || next != "keylatch setup vault" {
		t.Errorf("NextOf = %q, %v", next, ok)
	}
	if _, ok := NextOf(cause); ok {
		t.Error("NextOf found a command in a plain error")
	}
	if got := err.Error(); !strings.Contains(got, ErrVaultLocked.Message) || !strings.Contains(got, "exit status 1") {
		t.Errorf("Error() = %q", got)
	}
	if ErrVaultLocked.Cause != nil {
		t.Error("With changed the catalogue value")
	}
}

func TestErrorTextNamesTheNextCommand(t *testing.T) {
	for _, e := range Catalogue() {
		if !strings.Contains(e.Error(), e.Next) {
			t.Errorf("%s: Error() = %q lacks %q", e.Code, e.Error(), e.Next)
		}
	}
}

func TestCatalogueReturnsCopies(t *testing.T) {
	c := Catalogue()
	c[0].Next = "changed"
	if Catalogue()[0].Next == "changed" {
		t.Fatal("Catalogue hands out the shared values")
	}
}
