//go:build broker && windows

package broker_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/tests/broker/brokertest"
)

// These tests cover what a runner can reach without a stored secret. A test
// that stores a secret and mints it, or runs `sync` with env files through the
// broker so that the broker duplicates handles out of a normal user's process,
// needs a human presence proof: adopting a store and every sync apply ask for
// one, and a Windows runner has no way to answer it. The duplicate path is
// covered by unit tests instead (the client's offer over a real pipe, the
// broker's checks and duplication in the same process, and the access entry
// the client adds to its own process).

// handoffRefusals are the texts a served command printed when the broker could
// not give it its store.
var handoffRefusals = []string{
	"cannot give a served command its store",
	"not available on this platform",
	"file descriptor passing",
}

func assertNoHandoffRefusal(t *testing.T, res brokertest.Result) {
	t.Helper()
	for _, s := range handoffRefusals {
		if strings.Contains(res.Output(), s) {
			t.Fatalf("the broker could not hand the served command its store (%q):\n%s", s, res.Output())
		}
	}
}

// TestBrokerHandlesServedVerbsGetTheirStore runs call and mint through the
// installed Windows broker. With nothing stored the commands fail on the
// missing connection, which they can only report after the broker has handed
// them the store handle.
func TestBrokerHandlesServedVerbsGetTheirStore(t *testing.T) {
	b := brokertest.Setup(t)
	keylatch := installedKeylatchExe()

	t.Run("mint", func(t *testing.T) {
		res := b.AsUser(t, keylatch, "mint", "github-app", "--scope", "repo=octo/app", "--scope", "contents=read", "--format", "json")
		assertNoHandoffRefusal(t, res)
		if res.Code == 0 {
			t.Fatalf("mint succeeded with nothing stored:\n%s", res.Output())
		}
	})
	t.Run("call", func(t *testing.T) {
		res := b.AsUser(t, keylatch, "call", "github-app", "/user")
		assertNoHandoffRefusal(t, res)
		if res.Code == 0 {
			t.Fatalf("call succeeded with nothing stored:\n%s", res.Output())
		}
	})
}

// TestBrokerHandlesOtherAccountIsRefused shows that a second account cannot use
// the broker to obtain a store handle for the first.
func TestBrokerHandlesOtherAccountIsRefused(t *testing.T) {
	b := brokertest.Setup(t)
	res := b.AsOther(t, installedKeylatchExe(), "mint", "github-app", "--scope", "repo=octo/app", "--scope", "contents=read", "--format", "json")
	if res.Code == 0 {
		t.Fatalf("another account minted through the broker:\n%s", res.Output())
	}
}

// installedKeylatchExe is where the Windows install puts the command line tool.
func installedKeylatchExe() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "Keylatch", "keylatch.exe")
}
