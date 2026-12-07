package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/testutil"
)

var serviceCanary = "canary" + "-cli-service-" + "98fe"

type serviceFixture struct {
	broker *scriptedBroker
	out    *bytes.Buffer
	sealed []sealedCall
}

type sealedCall struct {
	scope, connection, dest string
	capability              []byte
}

func newServiceFixture(t *testing.T) *serviceFixture {
	t.Helper()
	testutil.SetupHermeticConfig(t)
	testutil.ClearLLMSessionEnv(t)
	f := &serviceFixture{broker: &scriptedBroker{}, out: &bytes.Buffer{}}
	prevInst, prevDial, prevSeal := brokerInstalled, dialBroker, sealCredential
	brokerInstalled = func(llmcontext.Lookup) bool { return true }
	dialBroker = func(llmcontext.Lookup) (brokerCaller, error) { return f.broker, nil }
	sealCredential = func(_ context.Context, scope, connection, dest string, capability []byte) error {
		f.sealed = append(f.sealed, sealedCall{scope, connection, dest, append([]byte(nil), capability...)})
		return nil
	}
	t.Cleanup(func() { brokerInstalled, dialBroker, sealCredential = prevInst, prevDial, prevSeal })
	return f
}

func (f *serviceFixture) run(t *testing.T, args ...string) error {
	t.Helper()
	cmd := NewRootCommand()
	cmd.SetOut(f.out)
	cmd.SetErr(f.out)
	cmd.SetArgs(append([]string{"broker", "service"}, args...))
	return cmd.ExecuteContext(context.Background())
}

func TestCredentialPaths(t *testing.T) {
	if p, err := credentialPath("system", "x"); err != nil || p != "/etc/credstore.encrypted/keylatch-x.cred" {
		t.Fatalf("system = %q %v", p, err)
	}
	if p, err := credentialPath("user", "x"); err != nil || !strings.HasSuffix(filepath.ToSlash(p), ".config/credstore.encrypted/keylatch-x.cred") {
		t.Fatalf("user = %q %v", p, err)
	}
}
